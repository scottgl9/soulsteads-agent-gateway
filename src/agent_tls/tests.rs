use super::*;
use crate::policy::Config as GatewayConfig;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use serde_json::json;

fn workload() -> (Certificate, Certificate, KeyPair) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, crate::random::<16>().unwrap());
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_key = KeyPair::generate().unwrap();
    let cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, ca_key);
    let mut client = CertificateParams::new(Vec::<String>::new()).unwrap();
    client
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let key = KeyPair::generate().unwrap();
    (cert, client.signed_by(&key, &issuer).unwrap(), key)
}

fn client(server: &Certificate, leaf: &Certificate, key: &KeyPair) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .add_root_certificate(reqwest::Certificate::from_pem(server.pem().as_bytes()).unwrap())
        .identity(
            reqwest::Identity::from_pem(
                format!("{}{}", leaf.pem(), key.serialize_pem()).as_bytes(),
            )
            .unwrap(),
        )
        .build()
        .unwrap()
}

#[tokio::test]
async fn workload_tls_reloads_server_chain_client_root_and_pins_on_open_connections() {
    let dir = env::temp_dir().join(format!(
        "gateway-tls-test-{}",
        crate::random::<16>().unwrap()
    ));
    std::fs::create_dir(&dir).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let source = dir.join("tls.json");
    let other_source = dir.join("other-tls.json");
    let g1 = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let g2 = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let w1 = workload();
    let w2 = workload();
    let write_config = |source: &Path,
                        index: usize,
                        server: &rcgen::CertifiedKey<KeyPair>,
                        ca: &Certificate,
                        leaf: &Certificate| {
        let chain = dir.join(format!("server-{index}.pem"));
        let private_key = dir.join(format!("key-{index}.pem"));
        let client_ca = dir.join(format!("ca-{index}.pem"));
        std::fs::write(&chain, server.cert.pem()).unwrap();
        std::fs::write(&private_key, server.signing_key.serialize_pem()).unwrap();
        std::fs::write(&client_ca, ca.pem()).unwrap();
        let pin: String = fingerprint(leaf.der().as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::write(
            source,
            json!({
                "chain": chain, "private_key": private_key, "client_ca": client_ca,
                "workloads": { (pin): "worker" }
            })
            .to_string(),
        )
        .unwrap();
    };
    write_config(&source, 1, &g1, &w1.0, &w1.1);
    write_config(&other_source, 2, &g2, &w2.0, &w2.1);
    let make_app = || {
        let config: GatewayConfig = serde_json::from_value(json!({
            "routes":{"read":{"method":"GET","url":"https://example.com/read"}},
            "agents":{"worker":["read"]}
        }))
        .unwrap();
        App::new(
            config,
            b"testing-only-admin-key-longer-than-32-bytes",
            |_| None,
        )
        .unwrap()
    };
    let app = make_app();
    let tls = Tls::from_path(&app, source.clone()).unwrap();
    let (_, agent) = crate::routers(app.clone());
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", socket.local_addr().unwrap());
    let run = tokio::spawn(serve(socket, agent, app.clone(), Some(tls.clone()), None));
    let old_client = client(&g1.cert, &w1.1, &w1.2);
    let mint = |client: &reqwest::Client, origin: &str| {
        client
            .post(format!("{origin}/v1/workload/keys"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(r#"{"routes":["read"],"ttl_seconds":90}"#)
    };
    let response = mint(&old_client, &origin).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let issued: serde_json::Value =
        serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    let script = |client: &reqwest::Client| {
        client
            .get(format!("{origin}/v1/client.py"))
            .bearer_auth(issued["key"].as_str().unwrap())
    };
    let other_app = make_app();
    let other_tls = Tls::from_path(&other_app, other_source).unwrap();
    let (_, other_router) = crate::routers(other_app.clone());
    let other_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_origin = format!("https://{}", other_socket.local_addr().unwrap());
    let other_run = tokio::spawn(serve(
        other_socket,
        other_router,
        other_app,
        Some(other_tls),
        None,
    ));
    let second_client = client(&g2.cert, &w2.1, &w2.2);
    let other_response = mint(&second_client, &other_origin).send().await.unwrap();
    assert_eq!(other_response.status(), StatusCode::CREATED);
    let other_issued: serde_json::Value =
        serde_json::from_slice(&other_response.bytes().await.unwrap()).unwrap();
    let first_leaf_second_server = client(&g2.cert, &w1.1, &w1.2);
    let second_leaf_first_server = client(&g1.cert, &w2.1, &w2.2);
    assert!(
        mint(&first_leaf_second_server, &other_origin)
            .send()
            .await
            .is_err()
    );
    assert!(
        mint(&second_leaf_first_server, &origin)
            .send()
            .await
            .is_err()
    );
    other_run.abort();

    // A failed reload retains the live snapshot.
    std::fs::write(&source, b"invalid JSON").unwrap();
    assert!(tls.reload(&app).is_err());
    let response = script(&old_client).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();

    write_config(&source, 2, &g2, &w2.0, &w2.1);
    tls.reload(&app).unwrap();
    // The pooled connection still has the previous TLS session, but each HTTP
    // request revalidates its certificate with the current snapshot.
    assert_eq!(
        script(&old_client).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let retired = client(&g2.cert, &w1.1, &w1.2);
    assert!(mint(&retired, &origin).send().await.is_err());
    let replacement = client(&g2.cert, &w2.1, &w2.2);
    assert_eq!(
        script(&replacement).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        mint(&replacement, &origin).send().await.unwrap().status(),
        StatusCode::CREATED
    );
    assert_eq!(
        replacement
            .get(format!("{origin}/v1/client.py"))
            .bearer_auth(other_issued["key"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    run.abort();
}
#[tokio::test]
async fn enrollment_requires_verified_leaf_owner_confirmation_and_survives_restart() {
    use std::os::unix::fs::DirBuilderExt;

    const ADMIN_KEY: &str = "workload-enrollment-fixture-bootstrap-key";
    const PASSWORD: &str = "workload-enrollment-fixture-owner-password";
    // macOS runner temp roots are long and Unix sockets have a small path limit.
    let dir = env::temp_dir().join(format!("gw-{}", crate::random::<12>().unwrap()));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let db = dir.join("operator.sqlite");
    let source = dir.join("tls.json");

    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, ca_key);
    let local_client = || {
        let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let key = KeyPair::generate().unwrap();
        (leaf.signed_by(&key, &issuer).unwrap(), key)
    };
    let (legacy_leaf, legacy_key) = local_client();
    let (new_leaf, new_key) = local_client();
    let (other_leaf, other_key) = local_client();
    let server = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let legacy_pin =
        crate::workload_enrollment::format_pin(&fingerprint(legacy_leaf.der().as_ref()));
    let new_pin = crate::workload_enrollment::format_pin(&fingerprint(new_leaf.der().as_ref()));
    std::fs::write(dir.join("server.pem"), server.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), server.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
    let write_config = |enabled: bool, alias: Option<&str>| {
        let mut workloads = json!({ (&legacy_pin): "worker" });
        if let Some(alias) = alias {
            workloads[&new_pin] = json!(alias);
        }
        std::fs::write(
            &source,
            json!({
                "chain": dir.join("server.pem"), "private_key": dir.join("key.pem"),
                "client_ca": dir.join("ca.pem"), "workloads": workloads,
                "enrollment_enabled": enabled,
            })
            .to_string(),
        )
        .unwrap();
    };
    write_config(true, None);
    let new_app = || {
        App::new(
            serde_json::from_value(json!({
                "routes":{"read":{"method":"GET","url":"https://example.com/read"}},
                "agents":{"worker":["read"],"other":["read"]},
            }))
            .unwrap(),
            ADMIN_KEY.as_bytes(),
            |_| None,
        )
        .unwrap()
        .enable_accounts(&db)
        .unwrap()
    };

    async fn start(
        app: App,
        source: &Path,
        browser_config: Option<&Path>,
    ) -> (
        Arc<Tls>,
        String,
        String,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let tls = Tls::from_path(&app, source.to_path_buf()).unwrap();
        let (admin, agent) = crate::routers(app.clone());
        let admin_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secure_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_addr = format!("http://{}", admin_socket.local_addr().unwrap());
        let secure_addr = format!("https://{}", secure_socket.local_addr().unwrap());
        let admin_task =
            tokio::spawn(async move { axum::serve(admin_socket, admin).await.unwrap() });
        let security = tls.clone();
        let browser = browser_config
            .map(crate::browser::BrowserConfig::load)
            .transpose()
            .unwrap();
        let secure_task = tokio::spawn(async move {
            serve(secure_socket, agent, app, Some(security), browser)
                .await
                .unwrap()
        });
        (tls, admin_addr, secure_addr, admin_task, secure_task)
    }

    // Axum may still hold App clones inside established HTTP connections
    // after the listener task has stopped. Wait for genuine Store release
    // before reopening the same database. Never weaken its ownership lock.
    async fn stop(
        admin_task: tokio::task::JoinHandle<()>,
        secure_task: tokio::task::JoinHandle<()>,
        store: std::sync::Weak<crate::operators::Store>,
    ) {
        admin_task.abort();
        secure_task.abort();
        let _ = admin_task.await;
        let _ = secure_task.await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while store.strong_count() != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fixture connections must release the prior operator database");
    }

    async fn json_request(
        builder: reqwest::RequestBuilder,
        input: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let res = builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(input.to_string())
            .send()
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.bytes().await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }
    async fn mint(client: &reqwest::Client, origin: &str) -> (StatusCode, serde_json::Value) {
        json_request(
            client.post(format!("{origin}/v1/workload/keys")),
            json!({"routes":["read"],"ttl_seconds":90}),
        )
        .await
    }
    async fn enroll(
        client: &reqwest::Client,
        origin: &str,
        agent: &str,
    ) -> (StatusCode, serde_json::Value) {
        json_request(
            client.post(format!("{origin}/v1/workload/enrollment")),
            json!({"agent":agent}),
        )
        .await
    }

    async fn mcp(
        client: &reqwest::Client,
        origin: &str,
        body: serde_json::Value,
    ) -> (StatusCode, String) {
        let response = client
            .post(format!("{origin}/v1/browser/mcp"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.text().await.unwrap())
    }
    fn sse_json(body: &str) -> serde_json::Value {
        let line = body
            .lines()
            .find(|line| line.starts_with("data: "))
            .unwrap();
        serde_json::from_str(line.trim_start_matches("data: ")).unwrap()
    }

    let worker_socket = dir.join("s");
    let worker_listener = tokio::net::UnixListener::bind(&worker_socket).unwrap();
    let worker_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed_calls = worker_calls.clone();
    let worker_app = Router::new().route(
        "/v1/control",
        post(move |Json(request): Json<serde_json::Value>| {
            let observed_calls = observed_calls.clone();
            async move {
                observed_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response = if request["op"] == "close" {
                    json!({"closed":true})
                } else {
                    json!({"text":"fixture page","refs":[]})
                };
                ([(header::CONTENT_TYPE, "application/json")], Json(response))
            }
        }),
    );
    tokio::spawn(async move { axum::serve(worker_listener, worker_app).await.unwrap() });
    let browser_config = dir.join("browser.json");
    std::fs::write(
            &browser_config,
            json!({"workloads":{"worker":{"site_id":"fixture","worker_socket":worker_socket,"inspect_only":true}}})
                .to_string(),
        )
        .unwrap();
    let app = new_app();
    let store = Arc::downgrade(app.accounts.as_ref().unwrap());
    let (tls, admin, origin, admin_task, secure_task) =
        start(app.clone(), &source, Some(&browser_config)).await;
    let operator = reqwest::Client::builder().no_proxy().build().unwrap();
    let legacy = client(&server.cert, &legacy_leaf, &legacy_key);
    let workload = client(&server.cert, &new_leaf, &new_key);
    let other = client(&server.cert, &other_leaf, &other_key);
    let (_, untrusted_leaf, untrusted_key) = self::workload();
    let untrusted = client(&server.cert, &untrusted_leaf, &untrusted_key);
    assert!(
        untrusted
            .get(format!("{origin}/v1/workload/enrollment"))
            .send()
            .await
            .is_err()
    );
    assert_eq!(
        operator
            .get(format!("{admin}/v1/workload/enrollment"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(mint(&legacy, &origin).await.0, StatusCode::CREATED);
    assert_eq!(
        enroll(&legacy, &origin, "worker").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(mint(&workload, &origin).await.0, StatusCode::UNAUTHORIZED);
    let (status, pending) = enroll(&workload, &origin, "worker").await;
    assert_eq!(status, StatusCode::CREATED, "{pending}");
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["fingerprint"], new_pin);
    assert_eq!(
        enroll(&workload, &origin, "worker").await,
        (StatusCode::OK, pending.clone())
    );
    assert_eq!(
        enroll(&workload, &origin, "other").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(mint(&workload, &origin).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        other
            .get(format!("{origin}/v1/workload/enrollment"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let credentials = json!({"username":"owner","password":PASSWORD});
    let (status, setup) = json_request(
        operator
            .post(format!("{admin}/v1/auth/setup"))
            .bearer_auth(ADMIN_KEY),
        credentials.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let owner = setup["token"].as_str().unwrap();
    let approve = || {
        operator
            .post(format!("{admin}/v1/workload-enrollments/{new_pin}/approve"))
            .bearer_auth(owner)
    };
    assert_eq!(
        json_request(
            approve(),
            json!({"revision":1,"verified_fingerprint":"0".repeat(64)})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        json_request(
            approve(),
            json!({"revision":0,"verified_fingerprint":new_pin})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, approved) = json_request(
        approve(),
        json!({"revision":1,"verified_fingerprint":new_pin}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "active");
    assert_eq!(approved["revision"], 2);
    for (client, pin) in [(&workload, &new_pin), (&legacy, &legacy_pin)] {
        let (status, pending) = json_request(
            client.post(format!("{origin}/v1/browser/access")),
            json!({"site_id":"fixture"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{pending}");
        let (status, active) = json_request(
            operator
                .post(format!("{admin}/v1/browser/access/{pin}"))
                .bearer_auth(owner),
            json!({"decision":"approve","revision":pending["revision"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{active}");
        assert_eq!(active["state"], "active");
    }
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}});
    let (status, body) = mcp(&workload, &origin, init).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(sse_json(&body)["result"]["protocolVersion"], "2025-03-26");
    let (status, _) = mcp(
        &workload,
        &origin,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, body) = mcp(
        &workload,
        &origin,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let catalog = sse_json(&body);
    let names: std::collections::BTreeSet<_> = catalog["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["close", "open", "snapshot"].into_iter().collect());
    let (status, body) = mcp(&workload, &origin, json!({"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"open","arguments":{"site_id":"not-configured"}}})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(worker_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let (status, body) = mcp(&workload, &origin, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open","arguments":{"site_id":"fixture"}}})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let opened = sse_json(&body);
    let open_data: serde_json::Value =
        serde_json::from_str(opened["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let browser_id = open_data["browser_id"].as_str().unwrap();
    assert_eq!(open_data["text"], "fixture page");
    for (name, arguments) in [
        ("click", json!({"browser_id":browser_id,"element_ref":"x"})),
        (
            "type",
            json!({"browser_id":browser_id,"element_ref":"x","text":"sample"}),
        ),
    ] {
        let (status, body) = mcp(&workload, &origin, json!({"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":name,"arguments":arguments}})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(sse_json(&body)["error"]["code"], -32600, "{body}");
    }
    assert_eq!(worker_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let (status, body) = mcp(
            &legacy,
            &origin,
            json!({"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"snapshot","arguments":{"browser_id":browser_id}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(sse_json(&body)["error"]["code"], -32600, "{body}");
    assert_eq!(worker_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let (status, body) = mcp(&workload, &origin, json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"snapshot","arguments":{"browser_id":browser_id}}})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(worker_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        operator
            .post(format!(
                "http://{}/v1/browser/mcp",
                origin.trim_start_matches("https://")
            ))
            .send()
            .await
            .is_err()
    );
    assert!(
        operator
            .post(format!("{origin}/v1/browser/mcp"))
            .send()
            .await
            .is_err()
    );
    assert_eq!(
        mcp(
            &other,
            &origin,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        operator
            .post(format!("{admin}/v1/browser/mcp"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        enroll(&workload, &origin, "worker").await.1["state"],
        "active"
    );
    let (status, minted) = mint(&workload, &origin).await;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let key = minted["key"].as_str().unwrap();
    let script = |client: &reqwest::Client| {
        client
            .get(format!("{origin}/v1/client.py"))
            .bearer_auth(key)
    };
    assert_eq!(
        script(&workload).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        script(&legacy).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let rules = || operator.put(format!("{admin}/v1/rules")).bearer_auth(owner);
    let (status, denied) = json_request(
        rules(),
        json!({
            "revision":0, "default":{"mode":"denylist","rules":[{"action":"deny"}]}, "agents":{}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(mint(&workload, &origin).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        json_request(rules(), json!({"revision":1,"default":null,"agents":{}}))
            .await
            .0,
        StatusCode::OK,
    );
    write_config(true, Some("other"));
    assert!(tls.reload(&app).is_err());
    assert_eq!(
        script(&workload).send().await.unwrap().status(),
        StatusCode::OK
    );
    write_config(false, None);
    tls.reload(&app).unwrap();
    assert_eq!(
        script(&workload).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(mint(&legacy, &origin).await.0, StatusCode::CREATED);
    write_config(true, None);
    tls.reload(&app).unwrap();
    assert_eq!(
        script(&workload).send().await.unwrap().status(),
        StatusCode::OK
    );

    // Close the clients tied to the old listeners. Keep connection reuse
    // within each phase, in particular across the revocation test below.
    drop((operator, legacy, workload, other, untrusted, app, tls));
    stop(admin_task, secure_task, store).await;
    let app = new_app();
    let store = Arc::downgrade(app.accounts.as_ref().unwrap());
    let (tls, admin, origin, admin_task, secure_task) =
        start(app, &source, Some(&browser_config)).await;
    let operator = reqwest::Client::builder().no_proxy().build().unwrap();
    let workload = client(&server.cert, &new_leaf, &new_key);
    let (status, login) =
        json_request(operator.post(format!("{admin}/v1/auth/login")), credentials).await;
    assert_eq!(status, StatusCode::OK);
    let owner = login["token"].as_str().unwrap();
    assert_eq!(
        mcp(
            &workload,
            &origin,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}})
        )
        .await
        .0,
        StatusCode::OK,
        "active browser approval did not survive a Gateway restart"
    );
    let (status, minted) = mint(&workload, &origin).await;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let key = minted["key"].as_str().unwrap();
    let revoke = || {
        operator
            .post(format!("{admin}/v1/workload-enrollments/{new_pin}/revoke"))
            .bearer_auth(owner)
    };
    let (status, revoked) = json_request(revoke(), json!({"revision":2})).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["revision"], 3);
    // Authentication is revoked on the same pooled mTLS client; this does not claim worker shutdown.
    assert_eq!(
        mcp(
            &workload,
            &origin,
            json!({"jsonrpc":"2.0","id":6,"method":"tools/list","params":{}})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(worker_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        workload
            .get(format!("{origin}/v1/client.py"))
            .bearer_auth(key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(mint(&workload, &origin).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        enroll(&workload, &origin, "worker").await.0,
        StatusCode::CONFLICT
    );
    drop((operator, workload, tls));
    stop(admin_task, secure_task, store).await;
    write_config(true, Some("other"));
    let fresh = new_app();
    assert!(Tls::from_path(&fresh, source.clone()).is_err());
    drop(fresh);
    write_config(true, None);
    let app = new_app();
    let store = Arc::downgrade(app.accounts.as_ref().unwrap());
    let (_, _, origin, admin_task, secure_task) = start(app, &source, None).await;
    let legacy = client(&server.cert, &legacy_leaf, &legacy_key);
    let workload = client(&server.cert, &new_leaf, &new_key);
    assert_eq!(mint(&legacy, &origin).await.0, StatusCode::CREATED);
    assert_eq!(
        mcp(
            &legacy,
            &origin,
            json!({"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "a listener without its own browser configuration must not expose browser MCP"
    );
    assert_eq!(mint(&workload, &origin).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        enroll(&workload, &origin, "worker").await.0,
        StatusCode::CONFLICT
    );
    drop((legacy, workload));
    stop(admin_task, secure_task, store).await;
}

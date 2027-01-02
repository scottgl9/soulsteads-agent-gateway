use super::*;
use crate::provider_tests::{TempDir, api, body, serve_tls_fixture};

fn sample() -> Value {
    serde_json::from_str(include_str!("../examples/controlled-actions.json")).unwrap()
}

fn build(config: Value) -> Result<App, &'static str> {
    App::new(
        serde_json::from_value(config).map_err(|_| "invalid syntax")?,
        ADMIN.as_bytes(),
        |name| {
            name.starts_with("GATEWAY_UPSTREAM_")
                .then(|| UPSTREAM_KEY.to_owned())
        },
    )
}

#[test]
fn fixed_action_contracts_reject_unsafe_configurations_and_payloads() {
    let app = build(sample()).unwrap();
    for (path, bad) in [
        (
            "/routes/github/url",
            json!("https://api.github.com/repos/t/org/pulls/1"),
        ),
        (
            "/routes/github/url",
            json!("https://other.example.com/repos/t/org/issues/1/comments"),
        ),
        (
            "/routes/github/url",
            json!("https://api.github.com/foo/../repos/t/org/issues/1/comments"),
        ),
        ("/routes/github/method", json!("GET")),
        ("/routes/github/bearer_env", Value::Null),
        ("/routes/github/posting/deny_patterns", json!(["["])),
        ("/routes/github/posting/auto_texts", json!(["Confidential"])),
        ("/routes/slack/posting/plugin/channel", json!("D0123456789")),
        (
            "/routes/instagram/posting/plugin/image_url",
            json!("http://localhost/image"),
        ),
        (
            "/routes/supplies/url",
            json!("https://api.stripe.com/v1/charges"),
        ),
        ("/routes/supplies/wallet/merchant", json!("other")),
        ("/routes/supplies/wallet/currency", json!("jpy")),
        ("/routes/supplies/wallet/daily_limit", json!(2499)),
        ("/routes/supplies/wallet/unit_amount", json!(u64::MAX)),
        (
            "/routes/supplies/wallet/success_url",
            json!("http://localhost/thanks"),
        ),
        ("/agent_modes", json!({"purchaser":{"supplies":"auto"}})),
        ("/agent_modes", json!({"publisher":{"x":"auto"}})),
    ] {
        let mut config = sample();
        *config.pointer_mut(path).unwrap() = bad;
        assert!(build(config).is_err(), "accepted {path}");
    }
    let mut config = sample();
    config["routes"]["github"]["posting"]["plugin"]["unexpected"] = json!("other");
    assert!(build(config).is_err());
    let mut config = sample();
    config["routes"]["github"]["approval"] = json!("required");
    assert!(build(config).is_err());
    let mut config = sample();
    config["routes"]["supplies"]["approval"] = json!("off");
    assert!(build(config).is_err());
    let mut config = sample();
    config["routes"]["another"] = config["routes"]["supplies"].clone();
    config["routes"]["another"]["wallet"]["daily_limit"] = json!(4000);
    assert!(build(config).is_err());
    for name in ["github", "supplies"] {
        let mut config = sample();
        config["routes"][name]["data_policy"] = json!({"response":{"ok":[true]}});
        assert!(build(config).is_err());
    }
    let post = app.routes["github"].posting.as_ref().unwrap();
    for bad in [
        r#"{"text":"a","text":"b"}"#,
        r#"{"text":"hi","to":"other"}"#,
        r#"{"text":"   "}"#,
        r#"{"text":"\u202e"}"#,
        r#"{"text":"ConFiDential"}"#,
    ] {
        assert!(post.prepare(bad.as_bytes()).is_err());
    }
    let wallet = app.routes["supplies"].wallet.as_ref().unwrap();
    for bad in [
        r#"{"quantity":1,"amount":1}"#,
        r#"{"quantity":1,"quantity":2}"#,
        r#"{"quantity":3}"#,
        r#"{"quantity":0}"#,
        r#"{"quantity":1.0}"#,
    ] {
        assert!(
            wallet
                .prepare(bad.as_bytes(), Some("sample-operation"))
                .is_err()
        );
    }
}

async fn send_action(
    agent: &Router,
    key: &str,
    name: &str,
    input: &Value,
    approval: Option<&str>,
    operation: Option<&str>,
) -> Response {
    let mut request = Request::post(format!("/v1/proxy/{name}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"));
    if let Some(id) = approval {
        request = request.header("gateway-approval", id);
    }
    if let Some(id) = operation {
        request = request.header(operations::HEADER, id);
    }
    agent
        .clone()
        .oneshot(request.body(Body::from(input.to_string())).unwrap())
        .await
        .unwrap()
}

async fn approve(admin: &Router, user: &str, pending: Response) -> (String, Value) {
    assert_eq!(pending.status(), 428);
    let id = body(pending).await["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/v1/approvals/{id}");
    let preview = body(api(admin, "GET", &path, Some(user), None).await).await;
    let details = serde_json::from_str(preview["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        api(admin, "POST", &path, Some(user), None).await.status(),
        204
    );
    (id, details)
}

async fn fixture_client(app: &mut App, provider: Router) -> tokio::task::JoinHandle<()> {
    let (addr, ca, server) = serve_tls_fixture(provider).await;
    let mut client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap());
    for route in app.routes.values() {
        client = client.resolve(route.url.host_str().unwrap(), addr);
    }
    app.client = client.build().unwrap();
    server
}

async fn client_rules(agent: &Router, key: &str) -> Value {
    let response = api(agent, "GET", "/v1/client.py", Some(key), None).await;
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    let source = std::str::from_utf8(&bytes).unwrap();
    let line = source
        .lines()
        .find_map(|line| {
            line.strip_prefix("OPERATIONS = json.loads(")
                .and_then(|l| l.strip_suffix(')'))
        })
        .unwrap();
    let json: String = serde_json::from_str(line).unwrap();
    serde_json::from_str(&json).unwrap()
}

fn form(data: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(data).into_owned().collect()
}

async fn posting_fixture(
    State(calls): State<Arc<AtomicUsize>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    data: axum::body::Bytes,
) -> Response {
    calls.fetch_add(1, Ordering::Relaxed);
    if uri.path().contains("OPS-42") {
        assert!(
            headers["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );
    } else {
        assert_eq!(headers["authorization"], format!("Bearer {UPSTREAM_KEY}"));
    }
    let input = serde_json::from_slice::<Value>(&data).unwrap_or_default();
    let response = match uri.path() {
        "/v25.0/123/feed" => {
            assert_eq!(form(&data)["message"], "Review & send");
            json!({"id":"123_44"})
        }
        "/v25.0/456/media" => {
            let fields = form(&data);
            assert_eq!(fields["caption"], "Review & send");
            assert_eq!(
                fields["image_url"],
                "https://assets.example.com/announcement.jpg"
            );
            json!({"id":"77"})
        }
        "/v25.0/456/media_publish" => {
            assert_eq!(form(&data)["creation_id"], "77");
            json!({"id":"88"})
        }
        "/rest/posts" => {
            assert_eq!(headers["linkedin-version"], "202606");
            assert_eq!(input["author"], "urn:li:person:example");
            assert_eq!(input["commentary"], "Review & send");
            return (StatusCode::CREATED, [("x-restli-id", "urn:li:share:1")]).into_response();
        }
        "/2/tweets" => {
            assert_eq!(input, json!({"text":"Review & send"}));
            json!({"data":{"id":"555"}})
        }
        "/api/v1/statuses" => {
            assert_eq!(
                input,
                json!({"status":"Review & send","visibility":"unlisted"})
            );
            json!({"id":"99"})
        }
        "/repos/example/project/issues/42/comments" => {
            assert!(
                input == json!({"body":"Build complete."})
                    || input == json!({"body":"Review & send"})
            );
            json!({"id":12,"private":"discard"})
        }
        "/rest/api/3/issue/OPS-42/comment" => {
            assert_eq!(
                input["body"]["content"][0]["content"][0]["text"],
                "Review & send"
            );
            json!({"id":"99"})
        }
        "/api/chat.postMessage" => {
            assert_eq!(input["channel"], "C0123456789");
            assert_eq!(input["mrkdwn"], false);
            json!({"ok":input["text"]=="Build complete.","channel":"C0123456789","ts":"1.1"})
        }
        _ => panic!("unexpected URL"),
    };
    Json(response).into_response()
}

#[tokio::test]
async fn publishing_uses_only_approved_text_and_provider_specific_requests() {
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = Router::new()
        .fallback(post(posting_fixture))
        .with_state(calls.clone());
    let mut config = sample();
    config["routes"].as_object_mut().unwrap().remove("supplies");
    config["agents"]
        .as_object_mut()
        .unwrap()
        .remove("purchaser");
    let mut app = build(config).unwrap();
    let task = fixture_client(&mut app, provider).await;
    let (admin, agent) = routers(app);
    let (developer, _) = issue(&admin, "builder", &["github", "jira", "slack"], 120).await;
    let rules = client_rules(&agent, &developer).await;
    assert_eq!(rules["github"]["approval_conditional"], true);
    assert!(rules["slack"]["approval_conditional"].is_null());
    let public = ["facebook", "instagram", "linkedin", "x", "mastodon"];
    let (publisher, _) = issue(&admin, "publisher", &public, 120).await;
    let (other, _) = issue(&admin, "builder", &["github"], 120).await;
    let custom = json!({"text":"Review & send"});
    let listed = json!({"text":"Build complete."});
    for (name, invalid, status) in [
        ("github", json!({"text":"CONFIDENTIAL"}), 403),
        ("github", json!({"text":"test","path":"/other"}), 422),
        ("slack", custom.clone(), 403),
        ("x", listed.clone(), 403),
    ] {
        assert_eq!(
            send_action(&agent, &developer, name, &invalid, None, None)
                .await
                .status(),
            status
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    for name in ["github", "slack"] {
        assert_eq!(
            body(send_action(&agent, &developer, name, &listed, None, None).await).await,
            json!({"posted":true})
        );
    }
    for name in public.into_iter().chain(["github", "jira"]) {
        let key = if public.contains(&name) {
            &publisher
        } else {
            &developer
        };
        let pending = send_action(&agent, key, name, &custom, None, None).await;
        let (id, preview) = approve(&admin, ADMIN, pending).await;
        assert_eq!(preview["text"], custom["text"]);
        if name == "instagram" {
            assert_eq!(
                preview["publish"],
                "https://graph.instagram.com/v25.0/456/media_publish"
            );
        }
        if name == "github" {
            assert_eq!(
                send_action(&agent, &other, name, &custom, Some(&id), None)
                    .await
                    .status(),
                403
            );
            assert_eq!(
                send_action(
                    &agent,
                    key,
                    name,
                    &json!({"text":"Review & send!"}),
                    Some(&id),
                    None
                )
                .await
                .status(),
                403
            );
        }
        let sent = send_action(&agent, key, name, &custom, Some(&id), None).await;
        assert_eq!(sent.status(), 200, "{name}");
        assert_eq!(body(sent).await, json!({"posted":true}));
        assert_eq!(
            send_action(&agent, key, name, &custom, Some(&id), None)
                .await
                .status(),
            403
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 10);
    assert_eq!(
        send_action(
            &agent,
            &developer,
            "slack",
            &json!({"text":"Build failed."}),
            None,
            None
        )
        .await
        .status(),
        502
    );
    task.abort();
}

fn checkout_fixture(calls: Arc<AtomicUsize>) -> Router {
    Router::new()
        .route("/v1/checkout/sessions", post(checkout_reply))
        .with_state(calls)
}

async fn checkout_reply(
    State(calls): State<Arc<AtomicUsize>>,
    headers: HeaderMap,
    data: axum::body::Bytes,
) -> Json<Value> {
    let n = calls.fetch_add(1, Ordering::Relaxed);
    assert_eq!(headers["stripe-account"], "acct_Example123");
    assert_eq!(headers["authorization"], format!("Bearer {UPSTREAM_KEY}"));
    let fields = form(&data);
    assert_eq!(fields["client_reference_id"], headers["idempotency-key"]);
    assert_eq!(fields["client_reference_id"].len(), 64);
    assert_eq!(fields["line_items[0][price_data][currency]"], "usd");
    assert_eq!(fields["line_items[0][price_data][unit_amount]"], "1250");
    assert_eq!(
        fields["line_items[0][price_data][product_data][name]"],
        "Notebook"
    );
    assert_eq!(fields["line_items[0][quantity]"], "2");
    assert_eq!(fields["mode"], "payment");
    assert_eq!(fields["payment_method_types[0]"], "card");
    assert!(!fields.contains_key("customer"));
    let expires = fields["expires_at"].parse::<i64>().unwrap();
    assert!((1800..=2100).contains(&(expires - unix_seconds().unwrap())));
    let host = if n == 1 {
        "other.example.com"
    } else {
        "checkout.stripe.com"
    };
    let total = if n == 2 { 2501 } else { 2500 };
    Json(
        json!({"id":"cs_test_fixture","url":format!("https://{host}/c/pay/cs_test_fixture#sensitive"),
            "amount_total":total,"currency":"usd","client_reference_id":fields["client_reference_id"],
            "mode":"payment","status":"open","payment_status":"unpaid","expires_at":expires}),
    )
}

#[tokio::test]
async fn checkout_needs_approval_and_human_payment_and_reserves_once_across_routes() {
    let dir = TempDir::new();
    let path = dir.0.join("wallet.sqlite");
    let mut config = sample();
    config["routes"]["other"] = config["routes"]["supplies"].clone();
    config["agents"]["purchaser"] = json!(["supplies", "other"]);
    config["routes"]["other"]["consequential"] = json!({
        "account":"purchasing","account_daily_limit":4,"operation_daily_limit":2
    });
    let mut app = build(config.clone())
        .unwrap()
        .enable_accounts(&path)
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = fixture_client(&mut app, checkout_fixture(calls.clone())).await;
    let checkouts = app.checkouts.clone();
    let (admin, agent) = routers(app);
    let login = json!({"username":"owner","password":"synthetic-owner-password"});
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(login.clone()),
    )
    .await;
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let operator_login = json!({"username":"reviewer","password":"synthetic-operator-password"});
    let mut user = operator_login.clone();
    user["role"] = json!("operator");
    assert_eq!(
        api(&admin, "POST", "/v1/users", Some(&owner), Some(user))
            .await
            .status(),
        201
    );
    let operator = body(api(&admin, "POST", "/v1/auth/login", None, Some(operator_login)).await)
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let keys = api(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"purchaser","routes":["supplies","other"],"ttl_seconds":90})),
    )
    .await;
    let key = body(keys).await["key"].as_str().unwrap().to_owned();
    assert_eq!(
        client_rules(&agent, &key).await["supplies"]["operation_id_required"],
        true
    );
    let order = json!({"quantity":2});
    let first = "synthetic-purchase-001";
    let second = "synthetic-purchase-002";
    assert_eq!(
        send_action(&agent, &key, "supplies", &order, None, None)
            .await
            .status(),
        428
    );
    let rejected = send_action(&agent, &key, "supplies", &order, None, Some(first)).await;
    let receipt = body(rejected).await;
    let denied = receipt["approval_id"].as_str().unwrap();
    assert_eq!(
        api(
            &admin,
            "DELETE",
            &format!("/v1/approvals/{denied}"),
            Some(&operator),
            None
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        send_action(&agent, &key, "supplies", &order, Some(denied), Some(first))
            .await
            .status(),
        403
    );
    let pending = send_action(&agent, &key, "supplies", &order, None, Some(first)).await;
    let (id, preview) = approve(&admin, &operator, pending).await;
    assert_eq!(preview["total_minor"], 2500);
    assert_eq!(preview["checkout"]["item"], "Notebook");
    assert_eq!(preview["checkout"]["merchant"], "acct_Example123");
    assert_eq!(preview["operation_id"], first);
    assert!(!preview.to_string().contains(UPSTREAM_KEY));
    assert_eq!(
        send_action(
            &agent,
            &key,
            "supplies",
            &json!({"quantity":1}),
            Some(&id),
            Some(first)
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        send_action(&agent, &key, "supplies", &order, Some(&id), Some(second))
            .await
            .status(),
        403
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let sent = send_action(&agent, &key, "supplies", &order, Some(&id), Some(first)).await;
    assert_eq!(sent.status(), 200);
    assert_eq!(body(sent).await, json!({"checkout_created":true}));
    let replay = send_action(&agent, &key, "supplies", &order, Some(&id), Some(first)).await;
    assert_eq!(replay.status(), 409);
    assert_eq!(
        body(replay).await,
        json!({"operation_id":first,"state":"succeeded","status":200})
    );
    let link_path = format!("/v1/operations/purchaser/{first}/checkout");
    assert_eq!(
        api(&agent, "GET", &link_path, Some(&key), None)
            .await
            .status(),
        404
    );
    assert_eq!(
        api(&admin, "GET", &link_path, Some(&key), None)
            .await
            .status(),
        401
    );
    assert_eq!(
        api(&admin, "GET", &link_path, Some(&operator), None)
            .await
            .status(),
        403
    );
    let link = api(&admin, "GET", &link_path, Some(&owner), None).await;
    assert_eq!(link.headers()[header::CACHE_CONTROL], "no-store");
    let link = body(link).await;
    assert_eq!(
        link["url"],
        "https://checkout.stripe.com/c/pay/cs_test_fixture#sensitive"
    );
    assert_eq!(link["order"]["total_minor"], 2500);
    assert!(!checkouts.lock().unwrap().available(
        "purchaser",
        first,
        link["expires"].as_i64().unwrap()
    ));
    let pending = send_action(&agent, &key, "other", &order, None, Some(second)).await;
    let (approval, _) = approve(&admin, &owner, pending).await;
    assert_eq!(
        send_action(&agent, &key, "other", &order, Some(&approval), Some(second))
            .await
            .status(),
        403
    );
    let vote = format!("/v1/approvals/{approval}");
    assert_eq!(
        api(&admin, "POST", &vote, Some(&owner), None)
            .await
            .status(),
        409
    );
    assert_eq!(
        api(&admin, "POST", &vote, Some(&operator), None)
            .await
            .status(),
        204
    );
    assert_eq!(
        send_action(&agent, &key, "other", &order, Some(&approval), Some(second))
            .await
            .status(),
        429
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    for who in [&operator, &owner] {
        let receipts = body(
            api(
                &admin,
                "GET",
                "/v1/operations?state=succeeded",
                Some(who),
                None,
            )
            .await,
        )
        .await;
        assert!(!receipts.to_string().contains("cs_test_"));
        assert_eq!(
            receipts["operations"][0]["checkout_available"].as_bool(),
            (who == &owner).then_some(true)
        );
    }
    assert_eq!(
        api(
            &admin,
            "PUT",
            "/v1/identities/workload/purchaser",
            Some(&owner),
            Some(json!({"suspended":true}))
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        api(&admin, "GET", &link_path, Some(&owner), None)
            .await
            .status(),
        403
    );
    let audit = body(api(&admin, "GET", "/v1/audit", Some(&owner), None).await).await;
    assert!(!audit.to_string().contains("cs_test_"));
    server.abort();
    drop((admin, agent, checkouts));
    let restarted = build(config).unwrap().enable_accounts(&path).unwrap();
    let store = restarted.accounts.as_ref().unwrap();
    let mut db = store.connection().unwrap();
    let tx = db.transaction().unwrap();
    assert_eq!(
        restarted.routes["supplies"]
            .wallet
            .as_ref()
            .unwrap()
            .reserve(&tx, 1250),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(
        !restarted
            .checkouts
            .lock()
            .unwrap()
            .available("purchaser", first, 0)
    );
}

#[tokio::test]
async fn checkout_rejects_unexpected_provider_url_or_total() {
    let mut app = build(sample()).unwrap();
    let calls = Arc::new(AtomicUsize::new(1));
    let server = fixture_client(&mut app, checkout_fixture(calls.clone())).await;
    let route = &app.routes["supplies"];
    let quote = route
        .wallet
        .as_ref()
        .unwrap()
        .prepare(br#"{"quantity":2}"#, Some("synthetic-purchase-003"))
        .unwrap();
    for _ in 0..2 {
        let request = app.client.post(route.url.clone()).bearer_auth(UPSTREAM_KEY);
        assert!(matches!(
            quote.execute(request, &"a".repeat(64)).await,
            Err(StatusCode::BAD_GATEWAY)
        ));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    server.abort();
}

#[tokio::test]
async fn instagram_publish_rule_revokes_pending_permission_before_media_creation() {
    let dir = TempDir::new();
    let mut app = build(sample())
        .unwrap()
        .enable_accounts(&dir.0.join("instagram.sqlite"))
        .unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let provider = Router::new()
        .fallback(post(posting_fixture))
        .with_state(count.clone());
    let server = fixture_client(&mut app, provider).await;
    let (admin, agent) = routers(app);
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":"owner","password":"synthetic-owner-password"})),
    )
    .await;
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let issued = api(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"publisher","routes":["instagram"],"ttl_seconds":90})),
    )
    .await;
    let key = body(issued).await["key"].as_str().unwrap().to_owned();
    let input = json!({"text":"Review & send"});
    let pending = send_action(&agent, &key, "instagram", &input, None, None).await;
    let (id, _) = approve(&admin, &owner, pending).await;
    let rules = json!({"revision":0,"agents":{},"default":{"mode":"denylist","rules":[
        {"action":"deny","methods":["POST"],"path":"/v25[.]0/456/media_publish"}]}});
    assert_eq!(
        api(&admin, "PUT", "/v1/rules", Some(&owner), Some(rules))
            .await
            .status(),
        200
    );
    let denied = send_action(&agent, &key, "instagram", &input, Some(&id), None).await;
    assert_eq!(denied.status(), 403);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    server.abort();
}

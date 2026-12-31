use super::*;
fn path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "operators-test-{}.sqlite",
        crate::random::<16>().unwrap()
    ))
}
#[test]
fn database_reopen_requires_the_previous_owner_to_exit() {
    let path = path();
    let owner = Store::open(&path).unwrap();
    assert!(matches!(
        Store::open(&path),
        Err("operator database is already in use")
    ));
    drop(owner);
    Store::open(&path).unwrap();
    fs::remove_file(&path).unwrap();
    #[cfg(target_os = "macos")]
    {
        let mut lock_path = path.into_os_string();
        lock_path.push(".lock");
        fs::remove_file(lock_path).unwrap();
    }
}
#[test]
fn sso_rotation_invalidates_existing_sessions_even_after_config_rollback() {
    let p = path();
    let store = Store::open(&p).unwrap();
    let current = |role| SsoConfig {
        issuer: "https://idp.example.com/tenant".into(),
        subjects: HashMap::from([("example-subject".into(), role)]),
    };
    let first_key = "fixture-proxy-assertion-key-number-one";
    let replacement_key = "fixture-proxy-assertion-key-number-two";
    let first = || Sso::validate(current(Role::Operator), first_key, b"revision one").unwrap();
    store.install_sso(first()).unwrap();
    let mut assertion = HeaderMap::new();
    for (header, value) in [
        ("x-soulsteads-sso-request", "1"),
        ("x-soulsteads-sso-issuer", "https://idp.example.com/tenant"),
        ("x-soulsteads-sso-subject", "example-subject"),
        ("x-soulsteads-sso-key", first_key),
    ] {
        assertion.insert(header, value.parse().unwrap());
    }
    let login = {
        let current = store.inner.sso.read().unwrap();
        let sso = current.as_ref().unwrap();
        let (username, role) = sso.authenticate(&assertion).unwrap();
        session_with_ttl(&store, username, role, SESSION_TTL, Some(sso.revision)).unwrap()
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", login.token).parse().unwrap(),
    );
    assert_eq!(store.require(&headers, Role::Operator), Ok(()));
    store.install_sso(first()).unwrap();
    assert_eq!(store.require(&headers, Role::Operator), Ok(()));
    store
        .install_sso(
            Sso::validate(current(Role::Viewer), replacement_key, b"revision two").unwrap(),
        )
        .unwrap();
    assert_eq!(
        store.require(&headers, Role::Operator),
        Err(StatusCode::UNAUTHORIZED)
    );
    {
        let current = store.inner.sso.read().unwrap();
        let sso = current.as_ref().unwrap();
        assert_eq!(sso.authenticate(&assertion), Err(StatusCode::UNAUTHORIZED));
        assertion.insert("x-soulsteads-sso-key", replacement_key.parse().unwrap());
        assert_eq!(
            sso.authenticate(&assertion),
            Ok(("sso:example-subject".into(), Role::Viewer))
        );
    }
    store.install_sso(first()).unwrap();
    assert_eq!(
        store.require(&headers, Role::Viewer),
        Err(StatusCode::UNAUTHORIZED)
    );
    drop(store);
    fs::remove_file(&p).unwrap();
}

#[test]
fn verifies_sso_proxy_issuer_subject_and_browser_boundary() {
    const ISSUER: &str = "https://idp.fixture.test/tenant";
    const KEY: &str = "fixture-only-proxy-key-over-32-bytes";
    let sso = Sso::validate(
        SsoConfig {
            issuer: ISSUER.into(),
            subjects: HashMap::from([("fixture-sub".into(), Role::Viewer)]),
        },
        KEY,
        b"test configuration",
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("x-soulsteads-sso-request", "1"),
        ("x-soulsteads-sso-issuer", ISSUER),
        ("x-soulsteads-sso-subject", "fixture-sub"),
        ("sec-fetch-site", "same-origin"),
    ] {
        headers.insert(name, axum::http::HeaderValue::from_static(value));
    }
    assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
    headers.insert(
        "x-soulsteads-sso-key",
        axum::http::HeaderValue::from_static(KEY),
    );
    assert_eq!(
        sso.authenticate(&headers),
        Ok(("sso:fixture-sub".into(), Role::Viewer))
    );
    headers.insert(
        "sec-fetch-site",
        axum::http::HeaderValue::from_static("cross-site"),
    );
    assert_eq!(sso.authenticate(&headers), Err(StatusCode::FORBIDDEN));
    headers.insert(
        "sec-fetch-site",
        axum::http::HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "x-soulsteads-sso-subject",
        axum::http::HeaderValue::from_static("unmapped"),
    );
    assert_eq!(sso.authenticate(&headers), Err(StatusCode::FORBIDDEN));
    headers.insert(
        "x-soulsteads-sso-issuer",
        axum::http::HeaderValue::from_static("https://another.fixture.test/tenant"),
    );
    assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
    headers.insert(
        "x-soulsteads-sso-issuer",
        axum::http::HeaderValue::from_static(ISSUER),
    );
    headers.append(
        "x-soulsteads-sso-key",
        axum::http::HeaderValue::from_static(KEY),
    );
    assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
}

#[test]
fn persists_rules_and_rejects_stale_revisions() {
    let p = path();
    let store = Store::open(&p).unwrap();
    assert!(
        Store::open(&p).is_err(),
        "a second gateway must not share the DB"
    );
    assert_eq!(store.load_rules().unwrap(), None);
    assert_eq!(store.save_rules(0, b"one").unwrap(), 1);
    assert_eq!(store.load_rules().unwrap(), Some((1, b"one".to_vec())));
    assert_eq!(store.save_rules(0, b"stale"), Err(StatusCode::CONFLICT));
    drop(store);
    let reopened = Store::open(&p).unwrap();
    assert_eq!(reopened.load_rules().unwrap(), Some((1, b"one".to_vec())));
    let _ = fs::remove_file(&p);
}

#[test]
fn cannot_mint_session_after_verified_account_changes() {
    let p = path();
    let store = Store::open(&p).unwrap();
    let verified = {
        let db = store.inner.db.lock().unwrap();
        db.execute(
            "INSERT INTO operators VALUES('owner','fixture-verifier-a','owner',1)",
            [],
        )
        .unwrap();
        let verified = account_snapshot(&db, "owner").unwrap().unwrap();
        db.execute(
            "UPDATE operators SET password_hash='fixture-verifier-b' WHERE username='owner'",
            [],
        )
        .unwrap();
        verified
    };
    assert!(matches!(
        session_for_snapshot(&store, "owner".into(), &verified, false),
        Err(StatusCode::UNAUTHORIZED)
    ));
    assert!(store.inner.sessions.lock().unwrap().is_empty());
    drop(store);
    fs::remove_file(&p).unwrap();
}

#[test]
fn self_password_change_allows_only_one_in_flight_per_account() {
    let p = path();
    let store = Store::open(&p).unwrap();
    {
        let _first = store.admit_password_change("first").unwrap();
        assert!(matches!(
            store.admit_password_change("first"),
            Err(StatusCode::TOO_MANY_REQUESTS)
        ));
        let _second = store.admit_password_change("second").unwrap();
    }
    assert!(store.admit_password_change("first").is_ok());
    drop(store);
    fs::remove_file(&p).unwrap();
    #[cfg(target_os = "macos")]
    {
        let mut lock_path = p.into_os_string();
        lock_path.push(".lock");
        fs::remove_file(lock_path).unwrap();
    }
}

#[test]
fn self_password_change_rechecks_account_and_session_at_commit() {
    for (case, change, expected) in [
        (
            "reset",
            "UPDATE operators SET password_hash='reset'",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "demoted",
            "UPDATE operators SET role='viewer'",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "disabled",
            "UPDATE operators SET enabled=0",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "suspended",
            "INSERT INTO suspended_identities VALUES('operator','caller')",
            StatusCode::FORBIDDEN,
        ),
        ("logged out", "", StatusCode::UNAUTHORIZED),
        ("expired", "", StatusCode::UNAUTHORIZED),
    ] {
        let p = path();
        let store = Store::open(&p).unwrap();
        let key = [1; 32];
        let old = {
            let db = store.connection().unwrap();
            db.execute(
                "INSERT INTO operators VALUES('caller','checked','operator',1)",
                [],
            )
            .unwrap();
            account_snapshot(&db, "caller").unwrap().unwrap()
        };
        let mut caller = Session {
            username: "caller".into(),
            role: Role::Operator,
            expires: Instant::now() + SESSION_TTL,
            sso_revision: None,
            desktop: false,
        };
        store
            .inner
            .sessions
            .lock()
            .unwrap()
            .insert(key, caller.clone());
        // Inject each change independently after snapshot verification. Account
        // drift is not concealed by session revocation, or vice versa.
        match case {
            "logged out" => {
                store.inner.sessions.lock().unwrap().remove(&key);
            }
            "expired" => {
                caller.expires = Instant::now();
                store
                    .inner
                    .sessions
                    .lock()
                    .unwrap()
                    .insert(key, caller.clone());
            }
            _ => {
                store.connection().unwrap().execute(change, []).unwrap();
            }
        }
        let before = account_snapshot(&store.connection().unwrap(), "caller")
            .unwrap()
            .unwrap();
        assert_eq!(
            commit_password_change(&store, &key, &caller, &old, "uncommitted"),
            Err(expected),
            "{case}"
        );
        let after = account_snapshot(&store.connection().unwrap(), "caller")
            .unwrap()
            .unwrap();
        assert_eq!(after, before, "{case}");
        drop(store);
        fs::remove_file(&p).unwrap();
        #[cfg(target_os = "macos")]
        {
            let mut lock_path = p.into_os_string();
            lock_path.push(".lock");
            fs::remove_file(lock_path).unwrap();
        }
    }
}

#[test]
fn last_enabled_owner_cannot_be_demoted_or_disabled() {
    let p = path();
    let store = Store::open(&p).unwrap();
    let password = hash_password("correct horse battery staple".to_owned()).unwrap();
    {
        let db = store.inner.db.lock().unwrap();
        db.execute(
            "INSERT INTO operators VALUES('owner',?1,'owner',1)",
            [&password],
        )
        .unwrap();
    }
    let mut sessions = HashMap::new();
    sessions.insert(
        [1; 32],
        Session {
            username: "owner".into(),
            role: Role::Owner,
            expires: Instant::now() + SESSION_TTL,
            sso_revision: None,
            desktop: false,
        },
    );
    *store.inner.sessions.lock().unwrap() = sessions;
    invalidate_user(&store, "owner");
    assert!(store.inner.sessions.lock().unwrap().is_empty());
    let owners: i64 = store
            .inner
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM operators AS o WHERE role='owner' AND enabled=1
                 AND NOT EXISTS (SELECT 1 FROM suspended_identities WHERE kind='operator' AND identity=o.username)",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(owners, 1);
    {
        let mut db = store.inner.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(
            prevent_last_owner_change(&tx, "owner", 1, "viewer", 1),
            Err(StatusCode::CONFLICT)
        );
        tx.rollback().unwrap();
    }
    drop(store);
    let _ = fs::remove_file(&p);
}

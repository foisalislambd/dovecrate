#![forbid(unsafe_code)]
//! Argon2 password verification, per-protocol access toggles, quota
//! enforcement, and JMAP service auth (mailox provisioning path).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dovecrate::jmap::{router, JmapState, SERVICE_ACCOUNT_HEADER};
use dovecrate::store::{
    hash_password, AccountAccess, AppendRequest, InMemoryMailStore, MailStore, Protocol,
};
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn argon2_plaintext_config_and_phc_provisioning_both_verify() {
    let store = InMemoryMailStore::new();
    // Config [[accounts]] path: plaintext in, Argon2id hash stored.
    store
        .ensure_account("alice@example.com", "alice-pass", 1 << 20)
        .await
        .unwrap();
    assert!(store
        .authenticate("alice@example.com", "alice-pass")
        .await
        .unwrap());
    assert!(!store
        .authenticate("alice@example.com", "wrong")
        .await
        .unwrap());
    assert!(!store
        .authenticate("nobody@example.com", "alice-pass")
        .await
        .unwrap());

    // Mailox provisioning path: PHC hash copied as-is.
    let phc = hash_password("bob-pass").unwrap();
    assert!(phc.starts_with("$argon2id$"));
    store
        .ensure_account("bob@example.com", &phc, 1 << 20)
        .await
        .unwrap();
    assert!(store
        .authenticate("bob@example.com", "bob-pass")
        .await
        .unwrap());
    assert!(!store.authenticate("bob@example.com", &phc).await.unwrap());

    // Re-ensuring with a different plaintext must not clobber a PHC hash.
    store
        .ensure_account("bob@example.com", "stale-config-pass", 1 << 20)
        .await
        .unwrap();
    assert!(store
        .authenticate("bob@example.com", "bob-pass")
        .await
        .unwrap());
}

#[tokio::test]
async fn per_protocol_toggles_gate_authentication() {
    let store = InMemoryMailStore::new();
    store
        .ensure_account("carol@example.com", "carol-pass", 1 << 20)
        .await
        .unwrap();
    for proto in [
        Protocol::Imap,
        Protocol::Pop3,
        Protocol::Sieve,
        Protocol::Dav,
        Protocol::Jmap,
    ] {
        assert!(store
            .authenticate_for("carol@example.com", "carol-pass", proto)
            .await
            .unwrap());
    }
    store
        .set_account_access(
            "carol@example.com",
            AccountAccess {
                imap: false,
                pop3: false,
                sieve: true,
                dav: false,
                jmap: false,
                eas: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.account_access("carol@example.com").await.unwrap(),
        AccountAccess {
            imap: false,
            pop3: false,
            sieve: true,
            dav: false,
            jmap: false,
            eas: false
        }
    );
    for proto in [
        Protocol::Imap,
        Protocol::Pop3,
        Protocol::Dav,
        Protocol::Jmap,
    ] {
        assert!(!store
            .authenticate_for("carol@example.com", "carol-pass", proto)
            .await
            .unwrap());
        assert!(!store
            .protocol_access("carol@example.com", proto)
            .await
            .unwrap());
    }
    assert!(store
        .authenticate_for("carol@example.com", "carol-pass", Protocol::Sieve)
        .await
        .unwrap());
    // Wrong password still fails on the enabled protocol.
    assert!(!store
        .authenticate_for("carol@example.com", "nope", Protocol::Sieve)
        .await
        .unwrap());
}

#[tokio::test]
async fn quota_enforced_on_append_and_copy_at_boundary() {
    let store = InMemoryMailStore::new();
    let raw = Bytes::from_static(b"Subject: quota\r\n\r\n0123456789");
    store
        .ensure_account("quota@example.com", "quota-pass", raw.len() as u64)
        .await
        .unwrap();
    // Exactly at the limit: allowed.
    let meta = store
        .append_message(AppendRequest {
            account: "quota@example.com".into(),
            mailbox: "INBOX".into(),
            raw: raw.clone(),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();
    // One more byte: rejected.
    let err = store
        .append_message(AppendRequest {
            account: "quota@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(b"x"),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("quota exceeded"), "err={err}");
    // Copying within the account also counts against quota.
    let err = store
        .copy_messages("quota@example.com", meta.mailbox_id, &[meta.uid], "Archive")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("quota exceeded"), "err={err}");
    let quota = store.get_quota("quota@example.com").await.unwrap();
    assert_eq!(quota.used_bytes, raw.len() as u64);
    assert_eq!(quota.message_count, 1);
}

async fn jmap_call(
    app: &axum::Router,
    auth: Option<&str>,
    account_header: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/jmap")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(auth) = auth {
        req = req.header(header::AUTHORIZATION, auth);
    }
    if let Some(account) = account_header {
        req = req.header(SERVICE_ACCOUNT_HEADER, account);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(json!(null)),
    )
}

#[tokio::test]
async fn jmap_service_auth_provisions_inbox_and_basic_respects_toggle() {
    let store = Arc::new(InMemoryMailStore::new());
    let app = router(
        JmapState::new(Arc::clone(&store), None, "http://127.0.0.1:8080")
            .with_service_secret(Some("test-service-secret-0123456789".to_string())),
    );
    let mailbox_get = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", {"accountId": "new@example.com", "ids": null}, "c1"]]
    });

    // No auth / wrong secret / missing account header: 401.
    for (auth, acct) in [
        (None, None),
        (
            Some("Bearer wrong-secret-value-0000"),
            Some("new@example.com"),
        ),
        (Some("Bearer test-service-secret-0123456789"), None),
    ] {
        let (status, _) = jmap_call(&app, auth, acct, mailbox_get.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // Service auth provisions the account; INBOX exists afterwards.
    let (status, body) = jmap_call(
        &app,
        Some("Bearer test-service-secret-0123456789"),
        Some("new@example.com"),
        mailbox_get.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let list = body["methodResponses"][0][1]["list"].as_array().unwrap();
    assert!(
        list.iter().any(|m| m["role"] == "inbox"),
        "mailboxes={list:?}"
    );
    assert!(store
        .list_accounts()
        .await
        .unwrap()
        .contains(&"new@example.com".to_string()));

    // Basic auth works, then stops working when jmap_access is turned off,
    // while service auth (provisioning) keeps working.
    store
        .ensure_account("dave@example.com", "dave-pass", 1 << 20)
        .await
        .unwrap();
    let basic = format!("Basic {}", BASE64.encode("dave@example.com:dave-pass"));
    let dave_get = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", {"accountId": "dave@example.com", "ids": null}, "c1"]]
    });
    let (status, _) = jmap_call(&app, Some(&basic), None, dave_get.clone()).await;
    assert_eq!(status, StatusCode::OK);
    store
        .set_account_access(
            "dave@example.com",
            AccountAccess {
                jmap: false,
                ..AccountAccess::default()
            },
        )
        .await
        .unwrap();
    let (status, _) = jmap_call(&app, Some(&basic), None, dave_get.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = jmap_call(
        &app,
        Some("Bearer test-service-secret-0123456789"),
        Some("dave@example.com"),
        dave_get,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

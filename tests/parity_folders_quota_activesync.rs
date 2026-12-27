#![forbid(unsafe_code)]
//! Parity wave: special-use folder auto-create/backfill, real quota
//! usage (store + JMAP Quota/get), and `ActiveSync` basic mail sync
//! (FolderSync/Sync/Ping/Provision/SendMail/Autodiscover).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dovecrate::activesync::wbxml::{
    airsync, compose_mail, email, folder, ping, provision, Element,
};
use dovecrate::activesync::{router as eas_router, ActiveSyncState};
use dovecrate::jmap::{router as jmap_router, JmapState, SubmissionRequest, SubmissionTransport};
use dovecrate::store::{
    AppendRequest, Flag, InMemoryMailStore, MailStore, SpecialUse, DEFAULT_QUOTA_BYTES,
};
use serde_json::{json, Value};
use tower::ServiceExt;

const ALICE: &str = "alice@example.com";
const PASS: &str = "alice-pass";

fn raw_msg(subject: &str, body: &str) -> Bytes {
    Bytes::from(format!(
        "From: Bob <bob@example.com>\r\nTo: Alice <{ALICE}>\r\nSubject: {subject}\r\n\
         Date: Sun, 27 Dec 2026 09:00:00 +0600\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    ))
}

async fn append(store: &InMemoryMailStore, mailbox: &str, subject: &str, body: &str) -> u32 {
    store
        .append_message(AppendRequest {
            account: ALICE.to_string(),
            mailbox: mailbox.to_string(),
            raw: raw_msg(subject, body),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap()
        .uid
}

fn roles(boxes: &[dovecrate::store::Mailbox]) -> Vec<(String, Option<SpecialUse>)> {
    let mut out: Vec<_> = boxes
        .iter()
        .map(|mb| (mb.name.clone(), mb.special_use))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[tokio::test]
async fn new_account_gets_special_use_folders() {
    let store = InMemoryMailStore::new();
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    let boxes = store.list_mailboxes(ALICE).await.unwrap();
    assert_eq!(
        roles(&boxes),
        vec![
            ("Archive".into(), Some(SpecialUse::Archive)),
            ("Drafts".into(), Some(SpecialUse::Drafts)),
            ("INBOX".into(), Some(SpecialUse::Inbox)),
            ("Junk".into(), Some(SpecialUse::Junk)),
            ("Sent".into(), Some(SpecialUse::Sent)),
            ("Trash".into(), Some(SpecialUse::Trash)),
        ]
    );
}

#[tokio::test]
async fn existing_account_backfills_missing_and_tags_plain_folders() {
    let store = InMemoryMailStore::new();
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    // Simulate a legacy account: Junk deleted, Trash present but
    // untagged (created by a client without SPECIAL-USE), Sent
    // renamed away by clearing its role first.
    store
        .set_mailbox_special_use(ALICE, "Junk", None)
        .await
        .unwrap();
    store.delete_mailbox(ALICE, "Junk").await.unwrap();
    let trash_id = store.get_mailbox(ALICE, "Trash").await.unwrap().id;
    store
        .set_mailbox_special_use(ALICE, "Trash", None)
        .await
        .unwrap();
    store
        .set_mailbox_special_use(ALICE, "Sent", None)
        .await
        .unwrap();
    store
        .rename_mailbox(ALICE, "Sent", "Sent Items")
        .await
        .unwrap();
    assert!(store.get_mailbox(ALICE, "Junk").await.is_err());

    // ensure_account on the existing account backfills.
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    let boxes = store.list_mailboxes(ALICE).await.unwrap();
    let by_name = |name: &str| boxes.iter().find(|mb| mb.name == name).unwrap();
    assert_eq!(by_name("Junk").special_use, Some(SpecialUse::Junk));
    assert_eq!(by_name("Sent").special_use, Some(SpecialUse::Sent));
    // Plain Trash was tagged in place, not duplicated.
    assert_eq!(by_name("Trash").id, trash_id);
    assert_eq!(by_name("Trash").special_use, Some(SpecialUse::Trash));
    assert_eq!(boxes.iter().filter(|mb| mb.name == "Trash").count(), 1);
    // The user's own folder is untouched.
    assert_eq!(by_name("Sent Items").special_use, None);

    // Idempotent: a second backfill changes nothing.
    let again = store.ensure_special_mailboxes(ALICE).await.unwrap();
    assert_eq!(again.len(), boxes.len());
}

#[tokio::test]
async fn special_use_folders_are_protected_and_roles_unique() {
    let store = InMemoryMailStore::new();
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    for name in ["Sent", "Drafts", "Trash", "Junk", "Archive", "INBOX"] {
        assert!(
            store.delete_mailbox(ALICE, name).await.is_err(),
            "delete {name} must be refused"
        );
        assert!(
            store
                .rename_mailbox(ALICE, name, "Elsewhere")
                .await
                .is_err(),
            "rename {name} must be refused"
        );
    }
    // A second mailbox cannot take an already-assigned role.
    assert!(store
        .create_mailbox(ALICE, "Sent Items", Some(SpecialUse::Sent))
        .await
        .is_err());
    assert!(store
        .set_mailbox_special_use(ALICE, "Archive", Some(SpecialUse::Sent))
        .await
        .is_err());
}

#[tokio::test]
async fn quota_usage_is_real_in_store_and_jmap() {
    let store = Arc::new(InMemoryMailStore::new());
    store.ensure_account(ALICE, PASS, 1 << 20).await.unwrap();
    let m1 = raw_msg("one", "hello");
    let m2 = raw_msg("two", "a longer body here");
    let expected = (m1.len() + m2.len()) as u64;
    for raw in [m1, m2] {
        store
            .append_message(AppendRequest {
                account: ALICE.to_string(),
                mailbox: "INBOX".to_string(),
                raw,
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();
    }
    let quota = store.get_quota(ALICE).await.unwrap();
    assert_eq!(quota.used_bytes, expected);
    assert_eq!(quota.message_count, 2);
    assert_eq!(quota.limit_bytes, 1 << 20);

    // JMAP Quota/get (webmail data) reports the same real usage.
    let app = jmap_router(JmapState::new(Arc::clone(&store), None, "http://localhost"));
    let basic = BASE64.encode(format!("{ALICE}:{PASS}"));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/jmap")
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:quota"],
                "methodCalls": [["Quota/get", {"accountId": ALICE}, "c0"]]
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let quota_obj = &value["methodResponses"][0][1]["list"][0];
    assert_eq!(quota_obj["resourceType"], "octets");
    assert_eq!(quota_obj["used"].as_u64().unwrap(), expected);
    assert_eq!(quota_obj["hardLimit"].as_u64().unwrap(), 1 << 20);
    assert_eq!(quota_obj["scope"], "account");

    // Expunging a message really reduces reported usage.
    let inbox = store.get_mailbox(ALICE, "INBOX").await.unwrap();
    store
        .update_flags(
            ALICE,
            inbox.id,
            &[1],
            dovecrate::store::FlagUpdate {
                operation: dovecrate::store::FlagOperation::Add,
                flags: BTreeSet::from([Flag::Deleted]),
            },
        )
        .await
        .unwrap();
    store.expunge_uids(ALICE, inbox.id, &[1]).await.unwrap();
    let quota = store.get_quota(ALICE).await.unwrap();
    assert_eq!(quota.message_count, 1);
    assert!(quota.used_bytes < expected);
}

// ---------- ActiveSync ----------

#[derive(Debug, Default)]
struct RecordingTransport {
    sent: Mutex<Vec<SubmissionRequest>>,
}

#[async_trait]
impl SubmissionTransport for RecordingTransport {
    async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
        self.sent.lock().unwrap().push(req);
        Ok("queued-1".to_string())
    }
}

async fn eas_app() -> (
    axum::Router,
    Arc<InMemoryMailStore>,
    Arc<RecordingTransport>,
) {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    let transport = Arc::new(RecordingTransport::default());
    let state = ActiveSyncState::new(Arc::clone(&store))
        .with_submission_transport(Some(Arc::clone(&transport) as Arc<dyn SubmissionTransport>))
        .with_public_url(Some("https://mail.example.com".to_string()));
    (eas_router(state), store, transport)
}

async fn eas_call(
    app: &axum::Router,
    cmd: &str,
    doc: Option<&Element>,
) -> (StatusCode, axum::http::HeaderMap, Bytes) {
    let basic = BASE64.encode(format!("{ALICE}:{PASS}"));
    let body = doc
        .map(dovecrate::activesync::wbxml::encode)
        .unwrap_or_default();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/Microsoft-Server-ActiveSync?Cmd={cmd}&User={ALICE}&DeviceId=test&DeviceType=Test"
        ))
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .header(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes)
}

fn decode(bytes: &Bytes) -> Element {
    dovecrate::activesync::wbxml::decode(bytes).unwrap()
}

fn folder_sync_doc(key: &str) -> Element {
    Element::new(
        folder::PAGE,
        folder::FOLDER_SYNC,
        vec![Element::text(folder::PAGE, folder::SYNC_KEY, key)],
    )
}

async fn folder_ids(app: &axum::Router) -> Vec<(String, String, String)> {
    let (status, _, bytes) = eas_call(app, "FolderSync", Some(&folder_sync_doc("0"))).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    assert_eq!(doc.child_text(folder::PAGE, folder::STATUS), Some("1"));
    doc.child(folder::PAGE, folder::CHANGES)
        .unwrap()
        .children_named(folder::PAGE, folder::ADD)
        .into_iter()
        .map(|add| {
            (
                add.child_text(folder::PAGE, folder::DISPLAY_NAME)
                    .unwrap()
                    .to_string(),
                add.child_text(folder::PAGE, folder::SERVER_ID)
                    .unwrap()
                    .to_string(),
                add.child_text(folder::PAGE, folder::TYPE)
                    .unwrap()
                    .to_string(),
            )
        })
        .collect()
}

fn sync_doc(collection_id: &str, key: &str, commands: Vec<Element>) -> Element {
    let mut collection = vec![
        Element::text(airsync::PAGE, airsync::CLASS, "Email"),
        Element::text(airsync::PAGE, airsync::SYNC_KEY, key),
        Element::text(airsync::PAGE, airsync::COLLECTION_ID, collection_id),
        Element::text(airsync::PAGE, airsync::GET_CHANGES, "1"),
        Element::text(airsync::PAGE, airsync::WINDOW_SIZE, "100"),
        Element::text(airsync::PAGE, airsync::DELETES_AS_MOVES, "1"),
    ];
    if !commands.is_empty() {
        collection.push(Element::new(airsync::PAGE, airsync::COMMANDS, commands));
    }
    Element::new(
        airsync::PAGE,
        airsync::SYNC,
        vec![Element::new(
            airsync::PAGE,
            airsync::COLLECTIONS,
            vec![Element::new(airsync::PAGE, airsync::COLLECTION, collection)],
        )],
    )
}

fn sync_collection(doc: &Element) -> &Element {
    doc.child(airsync::PAGE, airsync::COLLECTIONS)
        .unwrap()
        .child(airsync::PAGE, airsync::COLLECTION)
        .unwrap()
}

#[tokio::test]
async fn activesync_folder_sync_and_mail_sync_roundtrip() {
    let (app, store, _transport) = eas_app().await;
    append(&store, "INBOX", "First", "body one").await;
    append(&store, "INBOX", "Second", "body two").await;

    // FolderSync: special folders with EAS types.
    let folders = folder_ids(&app).await;
    let by_name = |name: &str| folders.iter().find(|(n, _, _)| n == name).unwrap().clone();
    assert_eq!(by_name("INBOX").2, "2");
    assert_eq!(by_name("Drafts").2, "3");
    assert_eq!(by_name("Trash").2, "4");
    assert_eq!(by_name("Sent").2, "5");
    assert_eq!(by_name("Junk").2, "12");
    let inbox_id = by_name("INBOX").1;

    // FolderSync with the returned key reports no changes.
    let (status, _, bytes) = eas_call(&app, "FolderSync", Some(&folder_sync_doc("0"))).await;
    assert_eq!(status, StatusCode::OK);
    let key = decode(&bytes)
        .child_text(folder::PAGE, folder::SYNC_KEY)
        .unwrap()
        .to_string();
    let (_, _, bytes) = eas_call(&app, "FolderSync", Some(&folder_sync_doc(&key))).await;
    let doc = decode(&bytes);
    assert_eq!(
        doc.child(folder::PAGE, folder::CHANGES)
            .unwrap()
            .child_text(folder::PAGE, folder::COUNT),
        Some("0")
    );

    // Initial Sync adds both messages with subject/body/read state.
    let (_, _, bytes) = eas_call(&app, "Sync", Some(&sync_doc(&inbox_id, "0", vec![]))).await;
    let doc = decode(&bytes);
    let collection = sync_collection(&doc);
    assert_eq!(
        collection.child_text(airsync::PAGE, airsync::STATUS),
        Some("1")
    );
    let sync_key = collection
        .child_text(airsync::PAGE, airsync::SYNC_KEY)
        .unwrap()
        .to_string();
    let adds = collection
        .child(airsync::PAGE, airsync::COMMANDS)
        .unwrap()
        .children_named(airsync::PAGE, airsync::ADD);
    assert_eq!(adds.len(), 2);
    let subjects: Vec<&str> = adds
        .iter()
        .map(|add| {
            add.child(airsync::PAGE, airsync::APPLICATION_DATA)
                .unwrap()
                .child_text(email::PAGE, email::SUBJECT)
                .unwrap()
        })
        .collect();
    assert!(subjects.contains(&"First") && subjects.contains(&"Second"));

    // Steady-state Sync: no changes.
    let (_, _, bytes) = eas_call(&app, "Sync", Some(&sync_doc(&inbox_id, &sync_key, vec![]))).await;
    let doc = decode(&bytes);
    assert!(sync_collection(&doc)
        .child(airsync::PAGE, airsync::COMMANDS)
        .is_none());

    // New mail arrives as Add; marking read elsewhere as Change.
    append(&store, "INBOX", "Third", "body three").await;
    let inbox = store.get_mailbox(ALICE, "INBOX").await.unwrap();
    store
        .update_flags(
            ALICE,
            inbox.id,
            &[1],
            dovecrate::store::FlagUpdate {
                operation: dovecrate::store::FlagOperation::Add,
                flags: BTreeSet::from([Flag::Seen]),
            },
        )
        .await
        .unwrap();
    let (_, _, bytes) = eas_call(&app, "Sync", Some(&sync_doc(&inbox_id, &sync_key, vec![]))).await;
    let doc = decode(&bytes);
    let collection = sync_collection(&doc);
    let sync_key = collection
        .child_text(airsync::PAGE, airsync::SYNC_KEY)
        .unwrap()
        .to_string();
    let commands = collection.child(airsync::PAGE, airsync::COMMANDS).unwrap();
    assert_eq!(
        commands.children_named(airsync::PAGE, airsync::ADD).len(),
        1
    );
    let changes = commands.children_named(airsync::PAGE, airsync::CHANGE);
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0]
            .child(airsync::PAGE, airsync::APPLICATION_DATA)
            .unwrap()
            .child_text(email::PAGE, email::READ),
        Some("1")
    );

    // Client marks UID 2 read via Sync Change, deletes UID 3
    // (DeletesAsMoves -> lands in Trash).
    let client_commands = vec![
        Element::new(
            airsync::PAGE,
            airsync::CHANGE,
            vec![
                Element::text(airsync::PAGE, airsync::SERVER_ID, "2"),
                Element::new(
                    airsync::PAGE,
                    airsync::APPLICATION_DATA,
                    vec![Element::text(email::PAGE, email::READ, "1")],
                ),
            ],
        ),
        Element::new(
            airsync::PAGE,
            airsync::DELETE,
            vec![Element::text(airsync::PAGE, airsync::SERVER_ID, "3")],
        ),
    ];
    let (_, _, bytes) = eas_call(
        &app,
        "Sync",
        Some(&sync_doc(&inbox_id, &sync_key, client_commands)),
    )
    .await;
    let doc = decode(&bytes);
    let responses = sync_collection(&doc)
        .child(airsync::PAGE, airsync::RESPONSES)
        .unwrap()
        .clone();
    for resp in &responses.children {
        assert_eq!(resp.child_text(airsync::PAGE, airsync::STATUS), Some("1"));
    }
    let meta = store.get_message_meta(ALICE, inbox.id, 2).await.unwrap();
    assert!(meta.flags.contains(&Flag::Seen));
    assert!(store.get_message_meta(ALICE, inbox.id, 3).await.is_err());
    let trash = store.get_mailbox(ALICE, "Trash").await.unwrap();
    assert_eq!(store.list_messages(ALICE, trash.id).await.unwrap().len(), 1);

    // Invalid sync key -> status 3 (restart folder from 0).
    let (_, _, bytes) = eas_call(&app, "Sync", Some(&sync_doc(&inbox_id, "bogus", vec![]))).await;
    let doc = decode(&bytes);
    assert_eq!(
        sync_collection(&doc).child_text(airsync::PAGE, airsync::STATUS),
        Some("3")
    );
}

#[tokio::test]
async fn activesync_ping_provision_sendmail_autodiscover_options() {
    let (app, store, transport) = eas_app().await;
    append(&store, "INBOX", "Ping me", "body").await;
    let folders = folder_ids(&app).await;
    let inbox_id = folders
        .iter()
        .find(|(n, _, _)| n == "INBOX")
        .unwrap()
        .1
        .clone();

    // OPTIONS advertises only implemented commands.
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/Microsoft-Server-ActiveSync")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let commands = resp
        .headers()
        .get("ms-asprotocolcommands")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(commands.contains("FolderSync") && commands.contains("Sync"));
    assert!(commands.contains("Search") && commands.contains("ItemOperations"));

    // Provision handshake (no policy enforced).
    let provision_doc = Element::new(
        provision::PAGE,
        provision::PROVISION,
        vec![Element::new(
            provision::PAGE,
            provision::POLICIES,
            vec![Element::new(
                provision::PAGE,
                provision::POLICY,
                vec![Element::text(
                    provision::PAGE,
                    provision::POLICY_TYPE,
                    "MS-EAS-Provisioning-WBXML",
                )],
            )],
        )],
    );
    let (status, _, bytes) = eas_call(&app, "Provision", Some(&provision_doc)).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    assert_eq!(
        doc.child_text(provision::PAGE, provision::STATUS),
        Some("1")
    );

    // Ping returns status 2 when mail arrives during the heartbeat.
    let ping_doc = Element::new(
        ping::PAGE,
        ping::PING,
        vec![
            Element::text(ping::PAGE, ping::HEARTBEAT_INTERVAL, "60"),
            Element::new(
                ping::PAGE,
                ping::FOLDERS,
                vec![Element::new(
                    ping::PAGE,
                    ping::FOLDER,
                    vec![
                        Element::text(ping::PAGE, ping::ID, inbox_id.clone()),
                        Element::text(ping::PAGE, ping::CLASS, "Email"),
                    ],
                )],
            ),
        ],
    );
    let app2 = app.clone();
    let mut ping_task = tokio::spawn(async move { eas_call(&app2, "Ping", Some(&ping_doc)).await });
    // Keep delivering mail until Ping answers. A single append after a
    // fixed sleep races Ping's initial snapshot: under CI load (Argon2
    // auth + parallel tests) the append can land before the snapshot,
    // so Ping sees no change and returns status 1 after the full 60s
    // heartbeat. Appending every second guarantees a change after the
    // snapshot, whenever it is taken.
    let (status, _, bytes) = loop {
        tokio::select! {
            joined = &mut ping_task => break joined.unwrap(),
            () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                append(&store, "INBOX", "New mail", "body").await;
            }
        }
    };
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    assert_eq!(doc.child_text(ping::PAGE, ping::STATUS), Some("2"));

    // SendMail (WBXML Mime) relays and files a Sent copy.
    let mime = format!(
        "From: Alice <{ALICE}>\r\nTo: Carol <carol@example.com>\r\nSubject: Hi Carol\r\n\r\nhello\r\n"
    );
    let mut mime_el = Element::empty(compose_mail::PAGE, compose_mail::MIME);
    mime_el.opaque = Some(mime.into_bytes());
    let send_doc = Element::new(
        compose_mail::PAGE,
        compose_mail::SEND_MAIL,
        vec![
            Element::text(compose_mail::PAGE, compose_mail::CLIENT_ID, "c1"),
            Element::empty(compose_mail::PAGE, compose_mail::SAVE_IN_SENT_ITEMS),
            mime_el,
        ],
    );
    let (status, _, _) = eas_call(&app, "SendMail", Some(&send_doc)).await;
    assert_eq!(status, StatusCode::OK);
    {
        let sent = transport.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].rcpt_to, vec!["carol@example.com".to_string()]);
    }
    let sent_box = store.get_mailbox(ALICE, "Sent").await.unwrap();
    assert_eq!(
        store.list_messages(ALICE, sent_box.id).await.unwrap().len(),
        1
    );

    // Autodiscover returns the MobileSync URL.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/autodiscover/autodiscover.xml")
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Body::from(format!(
            "<Autodiscover><Request><EMailAddress>{ALICE}</EMailAddress>\
             <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006</AcceptableResponseSchema></Request></Autodiscover>"
        )))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let xml = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(xml.contains("https://mail.example.com/Microsoft-Server-ActiveSync"));
    assert!(xml.contains(ALICE));

    // Unauthenticated command is refused.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Microsoft-Server-ActiveSync?Cmd=FolderSync")
        .body(Body::from(dovecrate::activesync::wbxml::encode(
            &folder_sync_doc("0"),
        )))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn activesync_folder_create_delete_and_estimate() {
    let (app, _store, _transport) = eas_app().await;
    let folders = folder_ids(&app).await;
    let sent_id = folders
        .iter()
        .find(|(n, _, _)| n == "Sent")
        .unwrap()
        .1
        .clone();
    let inbox_id = folders
        .iter()
        .find(|(n, _, _)| n == "INBOX")
        .unwrap()
        .1
        .clone();

    // Deleting a special folder is refused with status 3.
    let delete_doc = Element::new(
        folder::PAGE,
        folder::FOLDER_DELETE,
        vec![
            Element::text(folder::PAGE, folder::SYNC_KEY, "1"),
            Element::text(folder::PAGE, folder::SERVER_ID, sent_id),
        ],
    );
    let (_, _, bytes) = eas_call(&app, "FolderDelete", Some(&delete_doc)).await;
    assert_eq!(
        decode(&bytes).child_text(folder::PAGE, folder::STATUS),
        Some("3")
    );

    // Creating a normal folder works and shows up in FolderSync.
    let create_doc = Element::new(
        folder::PAGE,
        folder::FOLDER_CREATE,
        vec![
            Element::text(folder::PAGE, folder::SYNC_KEY, "1"),
            Element::text(folder::PAGE, folder::PARENT_ID, "0"),
            Element::text(folder::PAGE, folder::DISPLAY_NAME, "Projects"),
            Element::text(folder::PAGE, folder::TYPE, "12"),
        ],
    );
    let (_, _, bytes) = eas_call(&app, "FolderCreate", Some(&create_doc)).await;
    let doc = decode(&bytes);
    assert_eq!(doc.child_text(folder::PAGE, folder::STATUS), Some("1"));
    assert!(folder_ids(&app)
        .await
        .iter()
        .any(|(n, _, _)| n == "Projects"));

    // GetItemEstimate reports the real message count.
    let estimate_doc = Element::new(
        dovecrate::activesync::wbxml::item_estimate::PAGE,
        dovecrate::activesync::wbxml::item_estimate::GET_ITEM_ESTIMATE,
        vec![Element::new(
            dovecrate::activesync::wbxml::item_estimate::PAGE,
            dovecrate::activesync::wbxml::item_estimate::COLLECTIONS,
            vec![Element::new(
                dovecrate::activesync::wbxml::item_estimate::PAGE,
                dovecrate::activesync::wbxml::item_estimate::COLLECTION,
                vec![Element::text(
                    dovecrate::activesync::wbxml::item_estimate::PAGE,
                    dovecrate::activesync::wbxml::item_estimate::COLLECTION_ID,
                    inbox_id,
                )],
            )],
        )],
    );
    let (_, _, bytes) = eas_call(&app, "GetItemEstimate", Some(&estimate_doc)).await;
    let doc = decode(&bytes);
    let estimate = doc
        .child(
            dovecrate::activesync::wbxml::item_estimate::PAGE,
            dovecrate::activesync::wbxml::item_estimate::RESPONSE,
        )
        .unwrap()
        .child(
            dovecrate::activesync::wbxml::item_estimate::PAGE,
            dovecrate::activesync::wbxml::item_estimate::COLLECTION,
        )
        .unwrap()
        .child_text(
            dovecrate::activesync::wbxml::item_estimate::PAGE,
            dovecrate::activesync::wbxml::item_estimate::ESTIMATE,
        );
    assert_eq!(estimate, Some("0"));
}

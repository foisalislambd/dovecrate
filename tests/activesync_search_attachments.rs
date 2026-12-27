#![forbid(unsafe_code)]
//! ActiveSync `Search` (Mailbox store) and `ItemOperations` Fetch
//! (attachment download), plus attachment metadata in Sync.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dovecrate::activesync::wbxml::{
    airsync, airsync_base, email, folder, item_operations, search, Element,
};
use dovecrate::activesync::{router as eas_router, ActiveSyncState};
use dovecrate::store::{AppendRequest, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
use tower::ServiceExt;

const ALICE: &str = "alice@example.com";
const PASS: &str = "alice-pass";

fn raw_with_attachment() -> Bytes {
    // Attachment body "hello-eas" base64 = aGVsbG8tZWFz
    Bytes::from(
        "From: Bob <bob@example.com>\r\nTo: Alice <alice@example.com>\r\n\
         Subject: Quarterly report\r\nDate: Sun, 27 Dec 2026 09:00:00 +0600\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
         --b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nsee attached\r\n\
         --b1\r\nContent-Type: text/plain; name=\"note.txt\"\r\n\
         Content-Disposition: attachment; filename=\"note.txt\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\naGVsbG8tZWFz\r\n--b1--\r\n",
    )
}

async fn eas_app() -> (axum::Router, Arc<InMemoryMailStore>) {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account(ALICE, PASS, DEFAULT_QUOTA_BYTES)
        .await
        .unwrap();
    for (subject, raw) in [
        ("Quarterly report", raw_with_attachment()),
        (
            "Lunch plans",
            Bytes::from(
                "From: Bob <bob@example.com>\r\nTo: Alice <alice@example.com>\r\n\
                 Subject: Lunch plans\r\nContent-Type: text/plain\r\n\r\npizza?\r\n",
            ),
        ),
    ] {
        let _ = subject;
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
    let state = ActiveSyncState::new(Arc::clone(&store));
    (eas_router(state), store)
}

async fn eas_call(app: &axum::Router, cmd: &str, doc: &Element) -> (StatusCode, Bytes) {
    let basic = BASE64.encode(format!("{ALICE}:{PASS}"));
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/Microsoft-Server-ActiveSync?Cmd={cmd}&User={ALICE}&DeviceId=test&DeviceType=Test"
        ))
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .header(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
        .body(Body::from(dovecrate::activesync::wbxml::encode(doc)))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, bytes)
}

fn decode(bytes: &Bytes) -> Element {
    dovecrate::activesync::wbxml::decode(bytes).unwrap()
}

async fn inbox_id(app: &axum::Router) -> String {
    let doc = Element::new(
        folder::PAGE,
        folder::FOLDER_SYNC,
        vec![Element::text(folder::PAGE, folder::SYNC_KEY, "0")],
    );
    let (status, bytes) = eas_call(app, "FolderSync", &doc).await;
    assert_eq!(status, StatusCode::OK);
    decode(&bytes)
        .child(folder::PAGE, folder::CHANGES)
        .unwrap()
        .children_named(folder::PAGE, folder::ADD)
        .into_iter()
        .find(|add| add.child_text(folder::PAGE, folder::DISPLAY_NAME) == Some("INBOX"))
        .unwrap()
        .child_text(folder::PAGE, folder::SERVER_ID)
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn activesync_sync_emits_attachment_metadata_and_fetch_downloads_it() {
    let (app, _store) = eas_app().await;
    let inbox = inbox_id(&app).await;
    // Initial Sync: the report message carries attachment metadata.
    let sync = Element::new(
        airsync::PAGE,
        airsync::SYNC,
        vec![Element::new(
            airsync::PAGE,
            airsync::COLLECTIONS,
            vec![Element::new(
                airsync::PAGE,
                airsync::COLLECTION,
                vec![
                    Element::text(airsync::PAGE, airsync::CLASS, "Email"),
                    Element::text(airsync::PAGE, airsync::SYNC_KEY, "0"),
                    Element::text(airsync::PAGE, airsync::COLLECTION_ID, &inbox),
                    Element::text(airsync::PAGE, airsync::GET_CHANGES, "1"),
                ],
            )],
        )],
    );
    let (status, bytes) = eas_call(&app, "Sync", &sync).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    let collection = doc
        .child(airsync::PAGE, airsync::COLLECTIONS)
        .unwrap()
        .child(airsync::PAGE, airsync::COLLECTION)
        .unwrap();
    let adds = collection
        .child(airsync::PAGE, airsync::COMMANDS)
        .unwrap()
        .children_named(airsync::PAGE, airsync::ADD);
    assert_eq!(adds.len(), 2);
    let attachment = adds
        .iter()
        .filter_map(|add| {
            add.child(airsync::PAGE, airsync::APPLICATION_DATA)
                .and_then(|ad| ad.child(airsync_base::PAGE, airsync_base::ATTACHMENTS))
                .and_then(|atts| atts.child(airsync_base::PAGE, airsync_base::ATTACHMENT))
        })
        .next()
        .expect("one message has attachment metadata");
    assert_eq!(
        attachment.child_text(airsync_base::PAGE, airsync_base::DISPLAY_NAME),
        Some("note.txt")
    );
    assert_eq!(
        attachment.child_text(airsync_base::PAGE, airsync_base::CONTENT_TYPE),
        Some("text/plain")
    );
    assert_eq!(
        attachment.child_text(airsync_base::PAGE, airsync_base::ESTIMATED_DATA_SIZE),
        Some("9")
    );
    let file_ref = attachment
        .child_text(airsync_base::PAGE, airsync_base::FILE_REFERENCE)
        .unwrap()
        .to_string();

    // ItemOperations Fetch downloads the decoded bytes.
    let fetch = Element::new(
        item_operations::PAGE,
        item_operations::ITEM_OPERATIONS,
        vec![Element::new(
            item_operations::PAGE,
            item_operations::FETCH,
            vec![
                Element::text(item_operations::PAGE, item_operations::STORE, "Mailbox"),
                Element::text(airsync_base::PAGE, airsync_base::FILE_REFERENCE, &file_ref),
            ],
        )],
    );
    let (status, bytes) = eas_call(&app, "ItemOperations", &fetch).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    let resp_fetch = doc
        .child(item_operations::PAGE, item_operations::RESPONSE)
        .unwrap()
        .child(item_operations::PAGE, item_operations::FETCH)
        .unwrap();
    assert_eq!(
        resp_fetch.child_text(item_operations::PAGE, item_operations::STATUS),
        Some("1")
    );
    let data = resp_fetch
        .child(item_operations::PAGE, item_operations::PROPERTIES)
        .unwrap()
        .child(item_operations::PAGE, item_operations::DATA)
        .unwrap();
    assert_eq!(data.opaque.as_deref(), Some(b"hello-eas".as_slice()));
    assert_eq!(
        resp_fetch.child_text(item_operations::PAGE, item_operations::TOTAL),
        Some("9")
    );

    // Bogus FileReference -> status 6, not a panic/500.
    let bogus = Element::new(
        item_operations::PAGE,
        item_operations::ITEM_OPERATIONS,
        vec![Element::new(
            item_operations::PAGE,
            item_operations::FETCH,
            vec![
                Element::text(item_operations::PAGE, item_operations::STORE, "Mailbox"),
                Element::text(
                    airsync_base::PAGE,
                    airsync_base::FILE_REFERENCE,
                    format!("{inbox}:999:1"),
                ),
            ],
        )],
    );
    let (status, bytes) = eas_call(&app, "ItemOperations", &bogus).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    assert_eq!(
        doc.child(item_operations::PAGE, item_operations::RESPONSE)
            .unwrap()
            .child(item_operations::PAGE, item_operations::FETCH)
            .unwrap()
            .child_text(item_operations::PAGE, item_operations::STATUS),
        Some("6")
    );
}

#[tokio::test]
async fn activesync_search_mailbox_freetext() {
    let (app, _store) = eas_app().await;
    let inbox = inbox_id(&app).await;
    let search_doc = Element::new(
        search::PAGE,
        search::SEARCH,
        vec![Element::new(
            search::PAGE,
            search::STORE,
            vec![
                Element::text(search::PAGE, search::NAME, "Mailbox"),
                Element::new(
                    search::PAGE,
                    search::QUERY,
                    vec![Element::new(
                        search::PAGE,
                        search::AND,
                        vec![
                            Element::new(
                                search::PAGE,
                                search::EQUAL_TO,
                                vec![
                                    Element::empty(airsync::PAGE, airsync::COLLECTION_ID),
                                    Element::text(search::PAGE, search::VALUE, &inbox),
                                ],
                            ),
                            Element::text(search::PAGE, search::FREE_TEXT, "Quarterly"),
                        ],
                    )],
                ),
                Element::new(
                    search::PAGE,
                    search::OPTIONS,
                    vec![Element::text(search::PAGE, search::RANGE, "0-9")],
                ),
            ],
        )],
    );
    let (status, bytes) = eas_call(&app, "Search", &search_doc).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    assert_eq!(doc.child_text(search::PAGE, search::STATUS), Some("1"));
    let store = doc
        .child(search::PAGE, search::RESPONSE)
        .unwrap()
        .child(search::PAGE, search::STORE)
        .unwrap();
    assert_eq!(store.child_text(search::PAGE, search::STATUS), Some("1"));
    assert_eq!(store.child_text(search::PAGE, search::TOTAL), Some("1"));
    let results = store.children_named(search::PAGE, search::RESULT);
    assert_eq!(results.len(), 1);
    let props = results[0].child(search::PAGE, search::PROPERTIES).unwrap();
    assert_eq!(
        props.child_text(email::PAGE, email::SUBJECT),
        Some("Quarterly report")
    );
    let long_id = results[0]
        .child_text(search::PAGE, search::LONG_ID)
        .unwrap()
        .to_string();

    // Whole-item fetch via the Search LongId.
    let fetch = Element::new(
        item_operations::PAGE,
        item_operations::ITEM_OPERATIONS,
        vec![Element::new(
            item_operations::PAGE,
            item_operations::FETCH,
            vec![
                Element::text(item_operations::PAGE, item_operations::STORE, "Mailbox"),
                Element::text(search::PAGE, search::LONG_ID, &long_id),
            ],
        )],
    );
    let (status, bytes) = eas_call(&app, "ItemOperations", &fetch).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    let resp_fetch = doc
        .child(item_operations::PAGE, item_operations::RESPONSE)
        .unwrap()
        .child(item_operations::PAGE, item_operations::FETCH)
        .unwrap();
    assert_eq!(
        resp_fetch.child_text(item_operations::PAGE, item_operations::STATUS),
        Some("1")
    );
    assert_eq!(
        resp_fetch
            .child(item_operations::PAGE, item_operations::PROPERTIES)
            .unwrap()
            .child_text(email::PAGE, email::SUBJECT),
        Some("Quarterly report")
    );

    // GAL search is honestly unsupported (store status 3, no results).
    let gal = Element::new(
        search::PAGE,
        search::SEARCH,
        vec![Element::new(
            search::PAGE,
            search::STORE,
            vec![
                Element::text(search::PAGE, search::NAME, "GAL"),
                Element::new(
                    search::PAGE,
                    search::QUERY,
                    vec![Element::text(search::PAGE, search::FREE_TEXT, "Bob")],
                ),
            ],
        )],
    );
    let (status, bytes) = eas_call(&app, "Search", &gal).await;
    assert_eq!(status, StatusCode::OK);
    let doc = decode(&bytes);
    let store = doc
        .child(search::PAGE, search::RESPONSE)
        .unwrap()
        .child(search::PAGE, search::STORE)
        .unwrap();
    assert_eq!(store.child_text(search::PAGE, search::STATUS), Some("3"));
    assert_eq!(store.child_text(search::PAGE, search::TOTAL), Some("0"));
}

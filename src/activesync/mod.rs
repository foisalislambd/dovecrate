//! Exchange `ActiveSync` (EAS) basic mail sync over HTTP/WBXML.
//!
//! Implemented commands (protocol versions 12.1 / 14.0 / 14.1):
//! `FolderSync`, `Sync` (mail Add/Change/Delete/Fetch, client
//! read-flag `Change`, client `Delete` with `DeletesAsMoves`),
//! `Ping`, `Provision` (no device policy enforced), `SendMail` /
//! `SmartReply` / `SmartForward` (via the outbound SMTP relay),
//! `MoveItems`, `FolderCreate` / `FolderDelete` / `FolderUpdate`,
//! `GetItemEstimate`, `Search` (Mailbox store, `FreeText`),
//! `ItemOperations` Fetch (attachment download by `FileReference`,
//! whole-item fetch by collection/server id or Search `LongId`),
//! attachment metadata in Sync `ApplicationData`, `OPTIONS`
//! discovery, and POX Autodiscover
//! (`/autodiscover/autodiscover.xml`) pointing clients at
//! `/Microsoft-Server-ActiveSync`.
//!
//! Honest scope limits (basic mail sync, not full Exchange parity):
//! no calendar/contacts/tasks/notes sync (davbay serves those over
//! CalDAV/CardDAV; dovecrate has no davbay client), no legacy
//! `GetAttachment` (use `ItemOperations`), no GAL search, no
//! `Settings`, `ResolveRecipients`, or
//! meeting responses, `FilterType` date windows are ignored (the
//! whole mailbox syncs, paged by `WindowSize`), and `SmartReply` /
//! `SmartForward` send the client-composed MIME as-is without
//! server-side merging of the original message body. Sync keys are
//! stateless: they encode the mailbox MODSEQ watermark and max UID,
//! so no per-device server state is kept.

pub mod wbxml;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::jmap::{SubmissionRequest, SubmissionTransport};
use crate::store::{
    AppendRequest, Flag, FlagOperation, FlagUpdate, MailStore, Mailbox, MessageMeta,
    MetricProtocol, MetricsRegistry, ParsedMime, Protocol, SearchQuery, SpecialUse,
};
use wbxml::{
    airsync, airsync_base, compose_mail, email, folder, item_estimate, item_operations, move_items,
    ping, provision, search, Element,
};

/// Protocol versions advertised in `OPTIONS` responses.
pub const PROTOCOL_VERSIONS: &str = "12.1,14.0,14.1";
/// Commands advertised in `OPTIONS` responses. Only commands this
/// module actually implements are listed.
pub const PROTOCOL_COMMANDS: &str = "FolderSync,Sync,Ping,Provision,SendMail,SmartReply,SmartForward,MoveItems,FolderCreate,FolderDelete,FolderUpdate,GetItemEstimate,Search,ItemOperations";

const WBXML_CONTENT_TYPE: &str = "application/vnd.ms-sync.wbxml";
/// Hard cap on messages returned in one Sync response.
const MAX_WINDOW: usize = 512;
/// Default body truncation when the client sends no `BodyPreference`.
const DEFAULT_TRUNCATION: usize = 100 * 1024;

/// Shared state for the `ActiveSync` router.
#[derive(Debug)]
pub struct ActiveSyncState<S: MailStore> {
    /// Mail store.
    pub store: Arc<S>,
    /// Outbound relay for `SendMail`; `None` makes `SendMail` fail
    /// with HTTP 500 instead of silently dropping mail.
    pub submission_transport: Option<Arc<dyn SubmissionTransport>>,
    /// Public base URL for Autodiscover (e.g. `https://mail.example.com`).
    /// `None` derives it from the request Host / forwarded proto.
    pub public_url: Option<String>,
    /// Metrics registry.
    pub metrics: Arc<MetricsRegistry>,
}

impl<S: MailStore> Clone for ActiveSyncState<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            submission_transport: self.submission_transport.clone(),
            public_url: self.public_url.clone(),
            metrics: Arc::clone(&self.metrics),
        }
    }
}

impl<S: MailStore> ActiveSyncState<S> {
    /// Creates state with no outbound relay and no fixed public URL.
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            submission_transport: None,
            public_url: None,
            metrics: MetricsRegistry::new(),
        }
    }

    /// Sets the outbound relay used by `SendMail`.
    #[must_use]
    pub fn with_submission_transport(
        mut self,
        transport: Option<Arc<dyn SubmissionTransport>>,
    ) -> Self {
        self.submission_transport = transport;
        self
    }

    /// Sets the public base URL advertised by Autodiscover.
    #[must_use]
    pub fn with_public_url(mut self, public_url: Option<String>) -> Self {
        self.public_url = public_url.filter(|u| !u.trim().is_empty());
        self
    }

    /// Shares a metrics registry with the other protocol servers.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
        self.metrics = metrics;
        self
    }
}

/// Builds the `ActiveSync` + Autodiscover axum router. Merge it into
/// the JMAP HTTP router (same listener) or serve it standalone
/// behind the TLS reverse proxy that fronts the mail host.
pub fn router<S: MailStore + 'static>(state: ActiveSyncState<S>) -> Router {
    Router::new()
        .route(
            "/Microsoft-Server-ActiveSync",
            post(post_activesync::<S>).options(options_activesync::<S>),
        )
        .route(
            "/Microsoft-Server-ActiveSync/",
            post(post_activesync::<S>).options(options_activesync::<S>),
        )
        .route(
            "/autodiscover/autodiscover.xml",
            post(post_autodiscover::<S>).options(options_activesync::<S>),
        )
        .route(
            "/Autodiscover/Autodiscover.xml",
            post(post_autodiscover::<S>).options(options_activesync::<S>),
        )
        .route(
            "/autodiscover/Autodiscover.xml",
            post(post_autodiscover::<S>).options(options_activesync::<S>),
        )
        .with_state(state)
}

fn eas_headers() -> [(header::HeaderName, &'static str); 4] {
    [
        (
            header::HeaderName::from_static("ms-asprotocolversions"),
            PROTOCOL_VERSIONS,
        ),
        (
            header::HeaderName::from_static("ms-asprotocolcommands"),
            PROTOCOL_COMMANDS,
        ),
        (header::ALLOW, "OPTIONS,POST"),
        (header::CONTENT_TYPE, WBXML_CONTENT_TYPE),
    ]
}

async fn options_activesync<S: MailStore>(
    State(_state): State<ActiveSyncState<S>>,
) -> impl IntoResponse {
    (StatusCode::OK, eas_headers(), Bytes::new())
}

/// Authenticates HTTP Basic credentials against the mail store.
/// Accepts `user@domain` and `DOMAIN\user` usernames (the latter is
/// resolved against account local parts when unambiguous).
async fn authenticate<S: MailStore>(
    state: &ActiveSyncState<S>,
    headers: &HeaderMap,
) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = auth.strip_prefix("Basic ")?;
    let decoded = BASE64.decode(b64.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (user, pass) = pair.split_once(':')?;
    let user = user
        .rsplit('\\')
        .next()
        .unwrap_or(user)
        .trim()
        .to_ascii_lowercase();
    let account = if user.contains('@') {
        user
    } else {
        let accounts = state.store.list_accounts().await.ok()?;
        let matches: Vec<&String> = accounts
            .iter()
            .filter(|a| a.split('@').next() == Some(user.as_str()))
            .collect();
        if matches.len() == 1 {
            matches[0].clone()
        } else {
            return None;
        }
    };
    if state
        .store
        .authenticate_for(&account, pass, Protocol::Eas)
        .await
        .unwrap_or(false)
    {
        Some(account)
    } else {
        None
    }
}

fn unauthorized() -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        [
            (
                header::WWW_AUTHENTICATE,
                "Basic realm=\"dovecrate ActiveSync\"",
            ),
            (
                header::HeaderName::from_static("ms-asprotocolversions"),
                PROTOCOL_VERSIONS,
            ),
        ],
        Bytes::new(),
    )
        .into_response()
}

fn wbxml_response(root: &Element) -> axum::response::Response {
    (
        StatusCode::OK,
        eas_headers(),
        Bytes::from(wbxml::encode(root)),
    )
        .into_response()
}

async fn post_activesync<S: MailStore>(
    State(state): State<ActiveSyncState<S>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let _guard = state.metrics.track_session(MetricProtocol::ActiveSync);
    let Some(account) = authenticate(&state, &headers).await else {
        state.metrics.record_auth(MetricProtocol::ActiveSync, false);
        return unauthorized();
    };
    state.metrics.record_auth(MetricProtocol::ActiveSync, true);
    let cmd = params
        .get("Cmd")
        .or_else(|| params.get("cmd"))
        .cloned()
        .unwrap_or_default();
    debug!(%cmd, %account, "ActiveSync command");

    // SendMail may arrive as raw MIME instead of WBXML.
    if matches!(cmd.as_str(), "SendMail" | "SmartReply" | "SmartForward")
        && !looks_like_wbxml(&body)
    {
        return match send_mail(&state, &account, &body, true).await {
            Ok(()) => (StatusCode::OK, eas_headers(), Bytes::new()).into_response(),
            Err((status, msg)) => (status, msg).into_response(),
        };
    }

    let doc = if body.is_empty() {
        None
    } else {
        match wbxml::decode(&body) {
            Ok(doc) => Some(doc),
            Err(e) => {
                warn!(%cmd, error = %e, "ActiveSync WBXML decode failed");
                return (StatusCode::BAD_REQUEST, format!("invalid WBXML: {e}")).into_response();
            }
        }
    };

    let result = match cmd.as_str() {
        "FolderSync" => folder_sync(&state, &account, doc.as_ref()).await,
        "Sync" => sync(&state, &account, doc.as_ref()).await,
        "Ping" => ping_cmd(&state, &account, doc.as_ref()).await,
        "Provision" => Ok(provision_cmd(doc.as_ref())),
        "SendMail" | "SmartReply" | "SmartForward" => {
            return compose_mail_cmd(&state, &account, doc.as_ref()).await;
        }
        "MoveItems" => move_items_cmd(&state, &account, doc.as_ref()).await,
        "FolderCreate" => folder_create(&state, &account, doc.as_ref()).await,
        "FolderDelete" => folder_delete(&state, &account, doc.as_ref()).await,
        "FolderUpdate" => folder_update(&state, &account, doc.as_ref()).await,
        "GetItemEstimate" => get_item_estimate(&state, &account, doc.as_ref()).await,
        "Search" => search_cmd(&state, &account, doc.as_ref()).await,
        "ItemOperations" => item_operations_cmd(&state, &account, doc.as_ref()).await,
        _ => {
            return (
                StatusCode::NOT_IMPLEMENTED,
                format!("ActiveSync command {cmd:?} is not supported by dovecrate (basic mail sync only)"),
            )
                .into_response();
        }
    };
    match result {
        Ok(root) => wbxml_response(&root),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

fn looks_like_wbxml(body: &[u8]) -> bool {
    // WBXML header: version 0x01..=0x03, then public id / charset.
    body.len() >= 4 && (1..=3).contains(&body[0]) && body[2] == 0x6A
}

type CmdResult = Result<Element, (StatusCode, String)>;

fn server_error(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// EAS folder type for a mailbox (MS-ASCMD `FolderSync` `Type`).
fn folder_type(mb: &Mailbox) -> u32 {
    match mb.special_use {
        Some(SpecialUse::Inbox) => 2,
        Some(SpecialUse::Drafts) => 3,
        Some(SpecialUse::Trash) => 4,
        Some(SpecialUse::Sent) => 5,
        // Junk and Archive have no dedicated EAS type; expose them
        // as user-created mail folders (12) under their real names.
        Some(SpecialUse::Junk | SpecialUse::Archive) | None => 12,
    }
}

fn folder_add_element(mb: &Mailbox) -> Element {
    Element::new(
        folder::PAGE,
        folder::ADD,
        vec![
            Element::text(folder::PAGE, folder::SERVER_ID, mb.id.to_string()),
            Element::text(folder::PAGE, folder::PARENT_ID, "0"),
            Element::text(folder::PAGE, folder::DISPLAY_NAME, mb.name.clone()),
            Element::text(folder::PAGE, folder::TYPE, folder_type(mb).to_string()),
        ],
    )
}

/// Fingerprint of the folder hierarchy, used as the `FolderSync` key:
/// unchanged hierarchy + matching key means "no changes".
fn folder_sync_key(mailboxes: &[Mailbox]) -> String {
    let mut sorted: Vec<&Mailbox> = mailboxes.iter().collect();
    sorted.sort_by_key(|mb| mb.id);
    let mut hasher = Sha256::new();
    for mb in sorted {
        hasher.update(mb.id.as_bytes());
        hasher.update(mb.name.as_bytes());
        hasher.update(folder_type(mb).to_be_bytes());
    }
    let digest = hasher.finalize();
    format!("f{}", hex::encode(&digest[..8]))
}

async fn folder_sync<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let client_key = doc
        .and_then(|d| d.child_text(folder::PAGE, folder::SYNC_KEY))
        .unwrap_or("0")
        .to_string();
    let mailboxes = state
        .store
        .ensure_special_mailboxes(account)
        .await
        .map_err(server_error)?;
    let key = folder_sync_key(&mailboxes);
    let unchanged = client_key == key;
    let changes = if unchanged {
        vec![Element::text(folder::PAGE, folder::COUNT, "0")]
    } else {
        let mut changes = vec![Element::text(
            folder::PAGE,
            folder::COUNT,
            mailboxes.len().to_string(),
        )];
        changes.extend(mailboxes.iter().map(folder_add_element));
        changes
    };
    Ok(Element::new(
        folder::PAGE,
        folder::FOLDER_SYNC,
        vec![
            Element::text(folder::PAGE, folder::STATUS, "1"),
            Element::text(folder::PAGE, folder::SYNC_KEY, key),
            Element::new(folder::PAGE, folder::CHANGES, changes),
        ],
    ))
}

/// Stateless Sync key. `Initial` is key `0`; `Paging` continues an
/// initial sync that hit the window size (cursor = oldest UID sent,
/// watermark captured at initial-sync start); `Steady` is the
/// MODSEQ watermark plus the max UID that existed at that watermark
/// (new mail has a higher UID, which is how Add vs Change is told
/// apart without per-device state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncKey {
    Initial,
    Paging {
        cursor_uid: u32,
        watermark: u64,
        max_uid: u32,
    },
    Steady {
        watermark: u64,
        max_uid: u32,
    },
}

impl SyncKey {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw == "0" || raw.is_empty() {
            return Some(Self::Initial);
        }
        let parts: Vec<&str> = raw.split(':').collect();
        match parts.as_slice() {
            ["p", cursor, watermark, max_uid] => Some(Self::Paging {
                cursor_uid: cursor.parse().ok()?,
                watermark: watermark.parse().ok()?,
                max_uid: max_uid.parse().ok()?,
            }),
            ["s", watermark, max_uid] => Some(Self::Steady {
                watermark: watermark.parse().ok()?,
                max_uid: max_uid.parse().ok()?,
            }),
            _ => None,
        }
    }

    fn encode(self) -> String {
        match self {
            Self::Initial => "0".to_string(),
            Self::Paging {
                cursor_uid,
                watermark,
                max_uid,
            } => format!("p:{cursor_uid}:{watermark}:{max_uid}"),
            Self::Steady { watermark, max_uid } => format!("s:{watermark}:{max_uid}"),
        }
    }
}

struct BodyPref {
    /// 1 = plain text, 2 = HTML.
    kind: u32,
    truncation: usize,
}

fn parse_body_pref(options: Option<&Element>) -> BodyPref {
    let mut pref = BodyPref {
        kind: 1,
        truncation: DEFAULT_TRUNCATION,
    };
    if let Some(options) = options {
        for bp in options.children_named(airsync_base::PAGE, airsync_base::BODY_PREFERENCE) {
            let kind = bp
                .child(airsync_base::PAGE, airsync_base::TYPE)
                .and_then(Element::text_i64)
                .unwrap_or(1);
            // Prefer an explicit HTML preference over plain text;
            // ignore MIME (4) and other types we do not emit.
            if kind == 2 || (kind == 1 && pref.kind != 2) {
                pref.kind = kind as u32;
                if let Some(trunc) = bp
                    .child(airsync_base::PAGE, airsync_base::TRUNCATION_SIZE)
                    .and_then(Element::text_i64)
                {
                    if trunc > 0 {
                        pref.truncation = trunc as usize;
                    }
                }
            }
        }
    }
    pref
}

fn format_address(name: Option<&String>, email: &str) -> String {
    match name {
        Some(name) if !name.trim().is_empty() => format!("{} <{email}>", name.trim()),
        _ => email.to_string(),
    }
}

/// Builds the `ApplicationData` for one message (Email + `AirSyncBase`
/// Body + attachment metadata). `raw` is the stored RFC 5322 message.
/// `file_ref` is the `"{mailbox_id}:{uid}"` prefix clients echo back
/// in `ItemOperations` Fetch `FileReference`s (`{prefix}:{index}`).
fn application_data(meta: &MessageMeta, raw: &[u8], pref: &BodyPref, file_ref: &str) -> Element {
    let parsed = ParsedMime::parse(raw);
    let mut children = Vec::new();
    let join = |addrs: &[crate::store::EmailAddress]| {
        addrs
            .iter()
            .map(|a| format_address(a.name.as_ref(), &a.email))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !parsed.to.is_empty() {
        children.push(Element::text(email::PAGE, email::TO, join(&parsed.to)));
    }
    if !parsed.cc.is_empty() {
        children.push(Element::text(email::PAGE, email::CC, join(&parsed.cc)));
    }
    if let Some(from) = parsed.from.first() {
        children.push(Element::text(
            email::PAGE,
            email::FROM,
            format_address(from.name.as_ref(), &from.email),
        ));
    } else if !meta.headers.from.is_empty() {
        children.push(Element::text(
            email::PAGE,
            email::FROM,
            meta.headers.from.clone(),
        ));
    }
    children.push(Element::text(
        email::PAGE,
        email::SUBJECT,
        if parsed.subject.is_empty() {
            meta.headers.subject.clone()
        } else {
            parsed.subject.clone()
        },
    ));
    children.push(Element::text(
        email::PAGE,
        email::DATE_RECEIVED,
        meta.internal_date
            .format("%Y-%m-%dT%H:%M:%S.000Z")
            .to_string(),
    ));
    if let Some(to) = parsed.to.first() {
        children.push(Element::text(
            email::PAGE,
            email::DISPLAY_TO,
            to.name.clone().unwrap_or_else(|| to.email.clone()),
        ));
    }
    children.push(Element::text(email::PAGE, email::IMPORTANCE, "1"));
    children.push(Element::text(email::PAGE, email::MESSAGE_CLASS, "IPM.Note"));
    children.push(Element::text(
        email::PAGE,
        email::READ,
        if meta.flags.contains(&Flag::Seen) {
            "1"
        } else {
            "0"
        },
    ));

    let (body_kind, body_text) = if pref.kind == 2 {
        match &parsed.html_body {
            Some(html) => (2, html.clone()),
            None => (1, parsed.text_body.clone().unwrap_or_default()),
        }
    } else {
        (
            1,
            parsed
                .text_body
                .clone()
                .unwrap_or_else(|| crate::store::extract_body_text(raw)),
        )
    };
    let estimated = body_text.len();
    let truncated = estimated > pref.truncation;
    let mut data = body_text;
    if truncated {
        let mut cut = pref.truncation.min(data.len());
        while cut > 0 && !data.is_char_boundary(cut) {
            cut -= 1;
        }
        data.truncate(cut);
    }
    let preview: String = parsed
        .text_body
        .as_deref()
        .unwrap_or_default()
        .chars()
        .take(255)
        .collect();
    children.push(Element::new(
        airsync_base::PAGE,
        airsync_base::BODY,
        vec![
            Element::text(
                airsync_base::PAGE,
                airsync_base::TYPE,
                body_kind.to_string(),
            ),
            Element::text(
                airsync_base::PAGE,
                airsync_base::ESTIMATED_DATA_SIZE,
                estimated.to_string(),
            ),
            Element::text(
                airsync_base::PAGE,
                airsync_base::TRUNCATED,
                if truncated { "1" } else { "0" },
            ),
            Element::text(airsync_base::PAGE, airsync_base::DATA, data),
            Element::text(airsync_base::PAGE, airsync_base::PREVIEW, preview),
        ],
    ));
    children.push(Element::text(
        airsync_base::PAGE,
        airsync_base::NATIVE_BODY_TYPE,
        body_kind.to_string(),
    ));
    if !parsed.attachments.is_empty() {
        let attachments = parsed
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                let mut fields = vec![
                    Element::text(
                        airsync_base::PAGE,
                        airsync_base::DISPLAY_NAME,
                        att.filename
                            .clone()
                            .unwrap_or_else(|| format!("attachment-{}", idx + 1)),
                    ),
                    Element::text(
                        airsync_base::PAGE,
                        airsync_base::FILE_REFERENCE,
                        format!("{file_ref}:{}", idx + 1),
                    ),
                    // Method 1 = normal attachment.
                    Element::text(airsync_base::PAGE, airsync_base::METHOD, "1"),
                    Element::text(
                        airsync_base::PAGE,
                        airsync_base::ESTIMATED_DATA_SIZE,
                        att.size_bytes.to_string(),
                    ),
                    Element::text(
                        airsync_base::PAGE,
                        airsync_base::CONTENT_TYPE,
                        att.content_type.clone(),
                    ),
                ];
                if let Some(cid) = &att.content_id {
                    fields.push(Element::text(
                        airsync_base::PAGE,
                        airsync_base::CONTENT_ID,
                        cid.clone(),
                    ));
                }
                let inline = att
                    .disposition
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case("inline"));
                fields.push(Element::text(
                    airsync_base::PAGE,
                    airsync_base::IS_INLINE,
                    if inline { "1" } else { "0" },
                ));
                Element::new(airsync_base::PAGE, airsync_base::ATTACHMENT, fields)
            })
            .collect();
        children.push(Element::new(
            airsync_base::PAGE,
            airsync_base::ATTACHMENTS,
            attachments,
        ));
    }
    Element::new(airsync::PAGE, airsync::APPLICATION_DATA, children)
}

async fn message_element<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    mailbox_id: Uuid,
    meta: &MessageMeta,
    token: u8,
    pref: &BodyPref,
) -> Element {
    let raw = state
        .store
        .get_message_body(account, mailbox_id, meta.uid)
        .await
        .unwrap_or_default();
    Element::new(
        airsync::PAGE,
        token,
        vec![
            Element::text(airsync::PAGE, airsync::SERVER_ID, meta.uid.to_string()),
            application_data(meta, &raw, pref, &format!("{mailbox_id}:{}", meta.uid)),
        ],
    )
}

fn item_response(token: u8, server_id: &str, status: u32) -> Element {
    Element::new(
        airsync::PAGE,
        token,
        vec![
            Element::text(airsync::PAGE, airsync::SERVER_ID, server_id),
            Element::text(airsync::PAGE, airsync::STATUS, status.to_string()),
        ],
    )
}

async fn sync<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((StatusCode::BAD_REQUEST, "Sync requires a WBXML body".into()));
    };
    let _ = state.store.ensure_special_mailboxes(account).await;
    let collections = doc
        .child(airsync::PAGE, airsync::COLLECTIONS)
        .map(|c| c.children_named(airsync::PAGE, airsync::COLLECTION))
        .unwrap_or_default();
    let mut out_collections = Vec::new();
    for collection in collections {
        out_collections.push(sync_collection(state, account, collection).await);
    }
    Ok(Element::new(
        airsync::PAGE,
        airsync::SYNC,
        vec![Element::new(
            airsync::PAGE,
            airsync::COLLECTIONS,
            out_collections,
        )],
    ))
}

async fn sync_collection<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    collection: &Element,
) -> Element {
    let collection_id = collection
        .child_text(airsync::PAGE, airsync::COLLECTION_ID)
        .unwrap_or_default()
        .to_string();
    let class = collection
        .child_text(airsync::PAGE, airsync::CLASS)
        .unwrap_or("Email")
        .to_string();
    let raw_key = collection
        .child_text(airsync::PAGE, airsync::SYNC_KEY)
        .unwrap_or("0")
        .to_string();
    let fail = |status: u32, key: &str| {
        Element::new(
            airsync::PAGE,
            airsync::COLLECTION,
            vec![
                Element::text(airsync::PAGE, airsync::CLASS, class.clone()),
                Element::text(airsync::PAGE, airsync::SYNC_KEY, key),
                Element::text(airsync::PAGE, airsync::COLLECTION_ID, collection_id.clone()),
                Element::text(airsync::PAGE, airsync::STATUS, status.to_string()),
            ],
        )
    };
    if !class.eq_ignore_ascii_case("Email") {
        // Calendar/Contacts/Tasks sync is davbay's job (CalDAV/CardDAV).
        return fail(8, "0");
    }
    let Ok(mailbox_id) = Uuid::parse_str(&collection_id) else {
        return fail(8, "0");
    };
    let Ok(mailbox) = state.store.get_mailbox_by_id(account, mailbox_id).await else {
        return fail(8, "0");
    };
    let Some(key) = SyncKey::parse(&raw_key) else {
        // Invalid sync key: client restarts this folder from 0.
        return fail(3, "0");
    };
    let get_changes = collection
        .child(airsync::PAGE, airsync::GET_CHANGES)
        .and_then(Element::text_i64)
        .unwrap_or(1)
        != 0;
    let window = collection
        .child(airsync::PAGE, airsync::WINDOW_SIZE)
        .and_then(Element::text_i64)
        .map_or(100, |w| w.clamp(1, MAX_WINDOW as i64) as usize);
    let options = collection.child(airsync::PAGE, airsync::OPTIONS);
    let pref = parse_body_pref(options);
    let deletes_as_moves = collection
        .child(airsync::PAGE, airsync::DELETES_AS_MOVES)
        .and_then(Element::text_i64)
        .unwrap_or(1)
        != 0;

    // 1. Apply client commands first so the server-change scan below
    //    already reflects them.
    let mut responses = Vec::new();
    if let Some(commands) = collection.child(airsync::PAGE, airsync::COMMANDS) {
        for cmd in &commands.children {
            if cmd.page != airsync::PAGE {
                continue;
            }
            let server_id = cmd
                .child_text(airsync::PAGE, airsync::SERVER_ID)
                .unwrap_or_default()
                .to_string();
            let uid: Option<u32> = server_id.parse().ok();
            match cmd.token {
                airsync::CHANGE => {
                    let read = cmd
                        .child(airsync::PAGE, airsync::APPLICATION_DATA)
                        .and_then(|ad| ad.child(email::PAGE, email::READ))
                        .and_then(Element::text_i64);
                    let status = match (uid, read) {
                        (Some(uid), Some(read)) => {
                            let update = FlagUpdate {
                                operation: if read != 0 {
                                    FlagOperation::Add
                                } else {
                                    FlagOperation::Remove
                                },
                                flags: BTreeSet::from([Flag::Seen]),
                            };
                            match state
                                .store
                                .update_flags(account, mailbox_id, &[uid], update)
                                .await
                            {
                                Ok(updated) if !updated.is_empty() => 1,
                                _ => 8,
                            }
                        }
                        _ => 1, // unsupported change fields: acknowledge, keep server state
                    };
                    responses.push(item_response(airsync::CHANGE, &server_id, status));
                }
                airsync::DELETE => {
                    let status = match uid {
                        Some(uid) => {
                            delete_message(state, account, &mailbox, uid, deletes_as_moves).await
                        }
                        None => 8,
                    };
                    responses.push(item_response(airsync::DELETE, &server_id, status));
                }
                airsync::FETCH => {
                    let status = match uid {
                        Some(uid) => {
                            match state.store.get_message(account, mailbox_id, uid).await {
                                Ok(stored) => {
                                    let mut resp = item_response(airsync::FETCH, &server_id, 1);
                                    resp.children.push(application_data(
                                        &stored.meta,
                                        &stored.body,
                                        &pref,
                                        &format!("{mailbox_id}:{uid}"),
                                    ));
                                    responses.push(resp);
                                    continue;
                                }
                                Err(_) => 8,
                            }
                        }
                        None => 8,
                    };
                    responses.push(item_response(airsync::FETCH, &server_id, status));
                }
                airsync::ADD => {
                    // Draft creation via Sync Add (EAS 16) is not
                    // supported; we advertise 14.1 where clients use
                    // SendMail with SaveInSentItems / IMAP APPEND.
                    let client_id = cmd
                        .child_text(airsync::PAGE, airsync::CLIENT_ID)
                        .unwrap_or_default()
                        .to_string();
                    let mut resp = Element::new(
                        airsync::PAGE,
                        airsync::ADD,
                        vec![
                            Element::text(airsync::PAGE, airsync::CLIENT_ID, client_id),
                            Element::text(airsync::PAGE, airsync::STATUS, "6"),
                        ],
                    );
                    resp.children
                        .push(Element::text(airsync::PAGE, airsync::SERVER_ID, "0"));
                    responses.push(resp);
                }
                _ => {}
            }
        }
    }

    // 2. Server changes for the client's sync key.
    let status = state.store.mailbox_status(account, mailbox_id).await;
    let (highest_modseq, uid_next) = status.map_or((1, 1), |st| (st.highest_modseq, st.uid_next));
    let max_uid_now = uid_next.saturating_sub(1);
    let mut commands_out: Vec<Element> = Vec::new();
    let mut more_available = false;
    let new_key = if get_changes {
        match key {
            SyncKey::Initial | SyncKey::Paging { .. } => {
                let (cursor, watermark, max_uid) = match key {
                    SyncKey::Paging {
                        cursor_uid,
                        watermark,
                        max_uid,
                    } => (Some(cursor_uid), watermark, max_uid),
                    _ => (None, highest_modseq, max_uid_now),
                };
                let mut messages = state
                    .store
                    .list_messages(account, mailbox_id)
                    .await
                    .unwrap_or_default();
                // Newest first; paging continues with older UIDs.
                messages.sort_by_key(|m| std::cmp::Reverse(m.uid));
                if let Some(cursor) = cursor {
                    messages.retain(|m| m.uid < cursor);
                }
                let page: Vec<MessageMeta> = messages.iter().take(window).cloned().collect();
                more_available = messages.len() > page.len();
                for meta in &page {
                    commands_out.push(
                        message_element(state, account, mailbox_id, meta, airsync::ADD, &pref)
                            .await,
                    );
                }
                if more_available {
                    SyncKey::Paging {
                        cursor_uid: page.last().map_or(0, |m| m.uid),
                        watermark,
                        max_uid,
                    }
                } else {
                    SyncKey::Steady { watermark, max_uid }
                }
            }
            SyncKey::Steady { watermark, max_uid } => {
                let changed = state
                    .store
                    .list_messages_since_modseq(account, mailbox_id, watermark)
                    .await
                    .unwrap_or_default();
                let vanished = state
                    .store
                    .list_vanished_since(account, mailbox_id, watermark)
                    .await
                    .unwrap_or_default();
                let total = changed.len() + vanished.len();
                let mut sent = 0_usize;
                let mut new_watermark = watermark;
                for meta in &changed {
                    if sent >= window {
                        break;
                    }
                    let token = if meta.uid > max_uid {
                        airsync::ADD
                    } else {
                        airsync::CHANGE
                    };
                    commands_out.push(
                        message_element(state, account, mailbox_id, meta, token, &pref).await,
                    );
                    new_watermark = new_watermark.max(meta.modseq);
                    sent += 1;
                }
                if sent < window {
                    for uid in &vanished {
                        if sent >= window {
                            break;
                        }
                        commands_out.push(Element::new(
                            airsync::PAGE,
                            airsync::DELETE,
                            vec![Element::text(
                                airsync::PAGE,
                                airsync::SERVER_ID,
                                uid.to_string(),
                            )],
                        ));
                        sent += 1;
                    }
                }
                more_available = total > sent;
                if more_available {
                    // Advance only past what was sent; unsent changes
                    // (higher MODSEQ / vanished) are picked up next
                    // Sync. Vanished UIDs carry no MODSEQ here, so if
                    // any remain unsent keep the old watermark: resent
                    // Deletes are idempotent for clients.
                    let vanished_sent = sent.saturating_sub(changed.len().min(window));
                    if vanished_sent < vanished.len() && changed.len() <= window {
                        SyncKey::Steady { watermark, max_uid }
                    } else {
                        SyncKey::Steady {
                            watermark: new_watermark,
                            max_uid: max_uid_now,
                        }
                    }
                } else {
                    SyncKey::Steady {
                        watermark: highest_modseq.max(watermark),
                        max_uid: max_uid_now,
                    }
                }
            }
        }
    } else {
        key
    };

    let mut children = vec![
        Element::text(airsync::PAGE, airsync::CLASS, "Email"),
        Element::text(airsync::PAGE, airsync::SYNC_KEY, new_key.encode()),
        Element::text(airsync::PAGE, airsync::COLLECTION_ID, collection_id),
        Element::text(airsync::PAGE, airsync::STATUS, "1"),
    ];
    if !commands_out.is_empty() {
        children.push(Element::new(airsync::PAGE, airsync::COMMANDS, commands_out));
    }
    if !responses.is_empty() {
        children.push(Element::new(airsync::PAGE, airsync::RESPONSES, responses));
    }
    if more_available {
        children.push(Element::empty(airsync::PAGE, airsync::MORE_AVAILABLE));
    }
    Element::new(airsync::PAGE, airsync::COLLECTION, children)
}

/// Client Delete: move to Trash when `DeletesAsMoves` and the message
/// is not already in Trash; otherwise permanently expunge.
async fn delete_message<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    mailbox: &Mailbox,
    uid: u32,
    deletes_as_moves: bool,
) -> u32 {
    if deletes_as_moves && mailbox.special_use != Some(SpecialUse::Trash) {
        let trash_name = state
            .store
            .list_mailboxes(account)
            .await
            .ok()
            .and_then(|boxes| {
                boxes
                    .into_iter()
                    .find(|mb| mb.special_use == Some(SpecialUse::Trash))
                    .map(|mb| mb.name)
            })
            .unwrap_or_else(|| "Trash".to_string());
        return match state
            .store
            .move_messages(account, mailbox.id, &[uid], &trash_name)
            .await
        {
            Ok(moved) if !moved.is_empty() => 1,
            _ => 8,
        };
    }
    let flag_deleted = state
        .store
        .update_flags(
            account,
            mailbox.id,
            &[uid],
            FlagUpdate {
                operation: FlagOperation::Add,
                flags: BTreeSet::from([Flag::Deleted]),
            },
        )
        .await;
    match flag_deleted {
        Ok(updated) if !updated.is_empty() => {
            match state.store.expunge_uids(account, mailbox.id, &[uid]).await {
                Ok(_) => 1,
                Err(_) => 6,
            }
        }
        _ => 8,
    }
}

async fn ping_cmd<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((StatusCode::BAD_REQUEST, "Ping requires a WBXML body".into()));
    };
    let heartbeat = doc
        .child(ping::PAGE, ping::HEARTBEAT_INTERVAL)
        .and_then(Element::text_i64)
        .unwrap_or(60);
    if !(1..=3540).contains(&heartbeat) {
        return Ok(Element::new(
            ping::PAGE,
            ping::PING,
            vec![
                Element::text(ping::PAGE, ping::STATUS, "5"),
                Element::text(ping::PAGE, ping::HEARTBEAT_INTERVAL, "60"),
            ],
        ));
    }
    let folder_ids: Vec<Uuid> = doc
        .child(ping::PAGE, ping::FOLDERS)
        .map(|folders| {
            folders
                .children_named(ping::PAGE, ping::FOLDER)
                .into_iter()
                .filter_map(|f| f.child_text(ping::PAGE, ping::ID))
                .filter_map(|id| Uuid::parse_str(id).ok())
                .collect()
        })
        .unwrap_or_default();
    if folder_ids.is_empty() {
        return Ok(Element::new(
            ping::PAGE,
            ping::PING,
            vec![Element::text(ping::PAGE, ping::STATUS, "3")],
        ));
    }
    let snapshot = |state: &ActiveSyncState<S>, account: &str, ids: &[Uuid]| {
        let store = Arc::clone(&state.store);
        let account = account.to_string();
        let ids = ids.to_vec();
        async move {
            let mut out = Vec::new();
            for id in ids {
                let mark = store
                    .mailbox_status(&account, id)
                    .await
                    .map_or((0, 0), |st| (st.highest_modseq, st.messages));
                out.push((id, mark));
            }
            out
        }
    };
    let before = snapshot(state, account, &folder_ids).await;
    // Long-poll, capped at 5 minutes; clients simply re-Ping.
    let wait = Duration::from_secs((heartbeat as u64).min(300));
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = snapshot(state, account, &folder_ids).await;
        let changed: Vec<Uuid> = now
            .iter()
            .zip(before.iter())
            .filter(|(n, b)| n.1 != b.1)
            .map(|(n, _)| n.0)
            .collect();
        if !changed.is_empty() {
            let folders = changed
                .into_iter()
                .map(|id| {
                    Element::new(
                        ping::PAGE,
                        ping::FOLDER,
                        vec![Element::text(ping::PAGE, ping::ID, id.to_string())],
                    )
                })
                .collect();
            return Ok(Element::new(
                ping::PAGE,
                ping::PING,
                vec![
                    Element::text(ping::PAGE, ping::STATUS, "2"),
                    Element::new(ping::PAGE, ping::FOLDERS, folders),
                ],
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(Element::new(
                ping::PAGE,
                ping::PING,
                vec![Element::text(ping::PAGE, ping::STATUS, "1")],
            ));
        }
    }
}

/// Provision with no enforced device policy: acknowledge with an
/// empty policy document and a fixed policy key so clients that
/// require the Provision handshake can proceed.
fn provision_cmd(doc: Option<&Element>) -> Element {
    let policy_type = doc
        .and_then(|d| d.child(provision::PAGE, provision::POLICIES))
        .and_then(|p| p.child(provision::PAGE, provision::POLICY))
        .and_then(|p| p.child_text(provision::PAGE, provision::POLICY_TYPE))
        .unwrap_or("MS-EAS-Provisioning-WBXML")
        .to_string();
    let client_key = doc
        .and_then(|d| d.child(provision::PAGE, provision::POLICIES))
        .and_then(|p| p.child(provision::PAGE, provision::POLICY))
        .and_then(|p| p.child_text(provision::PAGE, provision::POLICY_KEY))
        .map(str::to_string);
    let mut policy = vec![
        Element::text(provision::PAGE, provision::POLICY_TYPE, policy_type),
        Element::text(provision::PAGE, provision::STATUS, "1"),
        Element::text(provision::PAGE, provision::POLICY_KEY, "1"),
    ];
    if client_key.is_none() {
        policy.push(Element::new(
            provision::PAGE,
            provision::DATA,
            vec![Element::empty(
                provision::PAGE,
                provision::EAS_PROVISION_DOC,
            )],
        ));
    }
    Element::new(
        provision::PAGE,
        provision::PROVISION,
        vec![
            Element::text(provision::PAGE, provision::STATUS, "1"),
            Element::new(
                provision::PAGE,
                provision::POLICIES,
                vec![Element::new(provision::PAGE, provision::POLICY, policy)],
            ),
        ],
    )
}

async fn compose_mail_cmd<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> axum::response::Response {
    let Some(doc) = doc else {
        return (StatusCode::BAD_REQUEST, "SendMail requires a body").into_response();
    };
    let save_in_sent = doc
        .child(compose_mail::PAGE, compose_mail::SAVE_IN_SENT_ITEMS)
        .is_some();
    let mime = doc
        .child(compose_mail::PAGE, compose_mail::MIME)
        .and_then(|m| {
            m.opaque
                .clone()
                .or_else(|| m.text.clone().map(String::into_bytes))
        });
    let Some(mime) = mime else {
        return (StatusCode::BAD_REQUEST, "SendMail without Mime content").into_response();
    };
    match send_mail(state, account, &mime, save_in_sent).await {
        Ok(()) => (StatusCode::OK, eas_headers(), Bytes::new()).into_response(),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

/// Relays a client-composed message via the outbound transport and
/// optionally files a copy in Sent. Fails honestly when no relay is
/// configured instead of silently dropping the mail.
async fn send_mail<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    raw: &[u8],
    save_in_sent: bool,
) -> Result<(), (StatusCode, String)> {
    let Some(transport) = &state.submission_transport else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "no outbound SMTP relay configured (set DOVECRATE_OUTBOUND_SMTP_ADDR); ActiveSync SendMail cannot send".into(),
        ));
    };
    let parsed = ParsedMime::parse(raw);
    let mut rcpt_to: Vec<String> = Vec::new();
    for addr in parsed.to.iter().chain(&parsed.cc).chain(&parsed.bcc) {
        if !rcpt_to.contains(&addr.email) {
            rcpt_to.push(addr.email.clone());
        }
    }
    if rcpt_to.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "SendMail message has no recipients".into(),
        ));
    }
    transport
        .send(SubmissionRequest {
            account: account.to_string(),
            email_id: Uuid::new_v4(),
            from: account.to_string(),
            rcpt_to,
            raw_message: Bytes::copy_from_slice(raw),
        })
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("relay failed: {e}"),
            )
        })?;
    if save_in_sent {
        let _ = state.store.ensure_special_mailboxes(account).await;
        let sent_name = state
            .store
            .list_mailboxes(account)
            .await
            .ok()
            .and_then(|boxes| {
                boxes
                    .into_iter()
                    .find(|mb| mb.special_use == Some(SpecialUse::Sent))
                    .map(|mb| mb.name)
            })
            .unwrap_or_else(|| "Sent".to_string());
        if let Err(e) = state
            .store
            .append_message(AppendRequest {
                account: account.to_string(),
                mailbox: sent_name,
                raw: Bytes::copy_from_slice(raw),
                flags: BTreeSet::from([Flag::Seen]),
                internal_date: None,
            })
            .await
        {
            warn!(%account, error = %e, "ActiveSync SendMail: filing Sent copy failed");
        }
    }
    Ok(())
}

async fn move_items_cmd<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "MoveItems requires a WBXML body".into(),
        ));
    };
    let mut responses = Vec::new();
    for mv in doc.children_named(move_items::PAGE, move_items::MOVE) {
        let src_msg = mv
            .child_text(move_items::PAGE, move_items::SRC_MSG_ID)
            .unwrap_or_default()
            .to_string();
        let src_fld = mv
            .child_text(move_items::PAGE, move_items::SRC_FLD_ID)
            .unwrap_or_default()
            .to_string();
        let dst_fld = mv
            .child_text(move_items::PAGE, move_items::DST_FLD_ID)
            .unwrap_or_default()
            .to_string();
        let (status, dst_msg) = move_one(state, account, &src_msg, &src_fld, &dst_fld).await;
        let mut children = vec![
            Element::text(move_items::PAGE, move_items::SRC_MSG_ID, src_msg),
            Element::text(move_items::PAGE, move_items::STATUS, status.to_string()),
        ];
        if let Some(dst) = dst_msg {
            children.push(Element::text(move_items::PAGE, move_items::DST_MSG_ID, dst));
        }
        responses.push(Element::new(
            move_items::PAGE,
            move_items::RESPONSE,
            children,
        ));
    }
    Ok(Element::new(
        move_items::PAGE,
        move_items::MOVE_ITEMS,
        responses,
    ))
}

async fn move_one<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    src_msg: &str,
    src_fld: &str,
    dst_fld: &str,
) -> (u32, Option<String>) {
    let (Ok(uid), Ok(src_id), Ok(dst_id)) = (
        src_msg.parse::<u32>(),
        Uuid::parse_str(src_fld),
        Uuid::parse_str(dst_fld),
    ) else {
        return (6, None);
    };
    let Ok(dst) = state.store.get_mailbox_by_id(account, dst_id).await else {
        return (2, None); // destination folder not found
    };
    match state
        .store
        .move_messages(account, src_id, &[uid], &dst.name)
        .await
    {
        Ok(moved) if !moved.is_empty() => (3, Some(moved[0].to_string())),
        _ => (1, None), // source item not found
    }
}

fn folder_cmd_response(token: u8, status: u32, server_id: Option<String>) -> Element {
    let mut children = vec![Element::text(
        folder::PAGE,
        folder::STATUS,
        status.to_string(),
    )];
    if let Some(id) = server_id {
        children.push(Element::text(folder::PAGE, folder::SERVER_ID, id));
    }
    children.push(Element::text(folder::PAGE, folder::SYNC_KEY, "1"));
    Element::new(folder::PAGE, token, children)
}

async fn folder_create<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "FolderCreate requires a WBXML body".into(),
        ));
    };
    let name = doc
        .child_text(folder::PAGE, folder::DISPLAY_NAME)
        .unwrap_or_default()
        .to_string();
    if name.is_empty() {
        return Ok(folder_cmd_response(folder::FOLDER_CREATE, 6, None));
    }
    match state.store.create_mailbox(account, &name, None).await {
        Ok(mb) => Ok(folder_cmd_response(
            folder::FOLDER_CREATE,
            1,
            Some(mb.id.to_string()),
        )),
        Err(e) if e.to_string().contains("already exists") => {
            Ok(folder_cmd_response(folder::FOLDER_CREATE, 2, None))
        }
        Err(_) => Ok(folder_cmd_response(folder::FOLDER_CREATE, 6, None)),
    }
}

async fn folder_delete<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "FolderDelete requires a WBXML body".into(),
        ));
    };
    let server_id = doc
        .child_text(folder::PAGE, folder::SERVER_ID)
        .unwrap_or_default();
    let Ok(id) = Uuid::parse_str(server_id) else {
        return Ok(folder_cmd_response(folder::FOLDER_DELETE, 4, None));
    };
    let Ok(mb) = state.store.get_mailbox_by_id(account, id).await else {
        return Ok(folder_cmd_response(folder::FOLDER_DELETE, 4, None));
    };
    match state.store.delete_mailbox(account, &mb.name).await {
        Ok(()) => Ok(folder_cmd_response(folder::FOLDER_DELETE, 1, None)),
        Err(e) if e.to_string().contains("special-use") => {
            Ok(folder_cmd_response(folder::FOLDER_DELETE, 3, None))
        }
        Err(_) => Ok(folder_cmd_response(folder::FOLDER_DELETE, 6, None)),
    }
}

async fn folder_update<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "FolderUpdate requires a WBXML body".into(),
        ));
    };
    let server_id = doc
        .child_text(folder::PAGE, folder::SERVER_ID)
        .unwrap_or_default();
    let new_name = doc
        .child_text(folder::PAGE, folder::DISPLAY_NAME)
        .unwrap_or_default()
        .to_string();
    let Ok(id) = Uuid::parse_str(server_id) else {
        return Ok(folder_cmd_response(folder::FOLDER_UPDATE, 4, None));
    };
    let Ok(mb) = state.store.get_mailbox_by_id(account, id).await else {
        return Ok(folder_cmd_response(folder::FOLDER_UPDATE, 4, None));
    };
    if new_name.is_empty() || new_name == mb.name {
        return Ok(folder_cmd_response(folder::FOLDER_UPDATE, 1, None));
    }
    match state
        .store
        .rename_mailbox(account, &mb.name, &new_name)
        .await
    {
        Ok(()) => Ok(folder_cmd_response(folder::FOLDER_UPDATE, 1, None)),
        Err(e) if e.to_string().contains("special-use") => {
            Ok(folder_cmd_response(folder::FOLDER_UPDATE, 3, None))
        }
        Err(e) if e.to_string().contains("already exists") => {
            Ok(folder_cmd_response(folder::FOLDER_UPDATE, 2, None))
        }
        Err(_) => Ok(folder_cmd_response(folder::FOLDER_UPDATE, 6, None)),
    }
}

async fn get_item_estimate<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "GetItemEstimate requires a WBXML body".into(),
        ));
    };
    let mut responses = Vec::new();
    if let Some(collections) = doc.child(item_estimate::PAGE, item_estimate::COLLECTIONS) {
        for collection in collections.children_named(item_estimate::PAGE, item_estimate::COLLECTION)
        {
            let collection_id = collection
                .child_text(item_estimate::PAGE, item_estimate::COLLECTION_ID)
                .unwrap_or_default()
                .to_string();
            let (status, estimate) = match Uuid::parse_str(&collection_id) {
                Ok(id) => match state.store.mailbox_status(account, id).await {
                    Ok(st) => (1, st.messages),
                    Err(_) => (2, 0),
                },
                Err(_) => (2, 0),
            };
            responses.push(Element::new(
                item_estimate::PAGE,
                item_estimate::RESPONSE,
                vec![
                    Element::text(
                        item_estimate::PAGE,
                        item_estimate::STATUS,
                        status.to_string(),
                    ),
                    Element::new(
                        item_estimate::PAGE,
                        item_estimate::COLLECTION,
                        vec![
                            Element::text(
                                item_estimate::PAGE,
                                item_estimate::COLLECTION_ID,
                                collection_id,
                            ),
                            Element::text(
                                item_estimate::PAGE,
                                item_estimate::ESTIMATE,
                                estimate.to_string(),
                            ),
                        ],
                    ),
                ],
            ));
        }
    }
    Ok(Element::new(
        item_estimate::PAGE,
        item_estimate::GET_ITEM_ESTIMATE,
        responses,
    ))
}

/// Collects `FreeText` terms and an optional `CollectionId` scope
/// from a Search `Query` tree (`And`/`Or`/`EqualTo` wrappers).
/// Date predicates (`GreaterThan`/`LessThan` on `DateReceived`) are
/// ignored, like `FilterType` windows in Sync.
fn collect_search_query(el: &Element, terms: &mut Vec<String>, collection: &mut Option<String>) {
    if el.page == search::PAGE && el.token == search::FREE_TEXT {
        if let Some(text) = el.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            terms.push(text.to_string());
        }
    }
    if el.page == search::PAGE && el.token == search::EQUAL_TO {
        // EqualTo children: the property element (e.g. AirSync
        // CollectionId, empty) plus a Search Value.
        let is_collection = el
            .children
            .iter()
            .any(|c| c.page == airsync::PAGE && c.token == airsync::COLLECTION_ID);
        if is_collection {
            if let Some(value) = el.child_text(search::PAGE, search::VALUE) {
                *collection = Some(value.to_string());
            }
        }
    }
    for child in &el.children {
        collect_search_query(child, terms, collection);
    }
}

/// `Search` command, Mailbox store only (no GAL). Free-text terms
/// must all match (subject/from/to/body via the store text search);
/// results are newest first, paged by the request `Range`.
async fn search_cmd<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Search requires a WBXML body".into(),
        ));
    };
    let store_el = doc.child(search::PAGE, search::STORE);
    let store_name = store_el
        .and_then(|st| st.child_text(search::PAGE, search::NAME))
        .unwrap_or("Mailbox")
        .to_string();
    let store_response = |status: u32, results: Vec<Element>, range: &str, total: usize| {
        let mut store_children = vec![Element::text(
            search::PAGE,
            search::STATUS,
            status.to_string(),
        )];
        store_children.extend(results);
        store_children.push(Element::text(search::PAGE, search::RANGE, range));
        store_children.push(Element::text(
            search::PAGE,
            search::TOTAL,
            total.to_string(),
        ));
        Element::new(
            search::PAGE,
            search::SEARCH,
            vec![
                Element::text(search::PAGE, search::STATUS, "1"),
                Element::new(
                    search::PAGE,
                    search::RESPONSE,
                    vec![Element::new(search::PAGE, search::STORE, store_children)],
                ),
            ],
        )
    };
    if !store_name.eq_ignore_ascii_case("Mailbox") {
        // GAL / DocumentLibrary search is not implemented.
        return Ok(store_response(3, Vec::new(), "0-0", 0));
    }
    let mut terms = Vec::new();
    let mut collection = None;
    if let Some(query) = store_el.and_then(|st| st.child(search::PAGE, search::QUERY)) {
        collect_search_query(query, &mut terms, &mut collection);
    }
    let (range_start, range_end) = store_el
        .and_then(|st| st.child(search::PAGE, search::OPTIONS))
        .and_then(|o| o.child_text(search::PAGE, search::RANGE))
        .and_then(|r| {
            let (a, b) = r.split_once('-')?;
            Some((
                a.trim().parse::<usize>().ok()?,
                b.trim().parse::<usize>().ok()?,
            ))
        })
        .unwrap_or((0, 99));
    let _ = state.store.ensure_special_mailboxes(account).await;
    let mailboxes = state
        .store
        .list_mailboxes(account)
        .await
        .map_err(server_error)?;
    let scoped: Vec<&Mailbox> = match &collection {
        Some(id) => mailboxes
            .iter()
            .filter(|mb| mb.id.to_string() == *id)
            .collect(),
        None => mailboxes.iter().collect(),
    };
    // (internal_date, mailbox_id, uid)
    let mut hits: Vec<(i64, Uuid, u32)> = Vec::new();
    for mb in scoped {
        let mut uids: Option<Vec<u32>> = None;
        for term in &terms {
            let query = SearchQuery {
                text_contains: Some(term.clone()),
                ..SearchQuery::default()
            };
            let found = state
                .store
                .search_messages(account, mb.id, &query)
                .await
                .unwrap_or_default();
            uids = Some(match uids {
                None => found,
                Some(prev) => prev.into_iter().filter(|u| found.contains(u)).collect(),
            });
        }
        let uids = match uids {
            Some(uids) => uids,
            None => state
                .store
                .list_messages(account, mb.id)
                .await
                .unwrap_or_default()
                .iter()
                .map(|m| m.uid)
                .collect(),
        };
        for uid in uids {
            if let Ok(meta) = state.store.get_message_meta(account, mb.id, uid).await {
                hits.push((meta.internal_date.timestamp(), mb.id, uid));
            }
        }
    }
    hits.sort_by_key(|h| std::cmp::Reverse(h.0));
    let total = hits.len();
    let pref = BodyPref {
        kind: 1,
        truncation: DEFAULT_TRUNCATION,
    };
    let mut results = Vec::new();
    for (_, mailbox_id, uid) in hits
        .iter()
        .skip(range_start)
        .take(range_end + 1 - range_start.min(range_end + 1))
    {
        let Ok(stored) = state.store.get_message(account, *mailbox_id, *uid).await else {
            continue;
        };
        let mut properties = vec![
            Element::text(airsync::PAGE, airsync::CLASS, "Email"),
            Element::text(
                airsync::PAGE,
                airsync::COLLECTION_ID,
                mailbox_id.to_string(),
            ),
            Element::text(airsync::PAGE, airsync::SERVER_ID, uid.to_string()),
        ];
        let app_data = application_data(
            &stored.meta,
            &stored.body,
            &pref,
            &format!("{mailbox_id}:{uid}"),
        );
        properties.extend(app_data.children);
        results.push(Element::new(
            search::PAGE,
            search::RESULT,
            vec![
                Element::text(search::PAGE, search::LONG_ID, format!("{mailbox_id}:{uid}")),
                Element::new(search::PAGE, search::PROPERTIES, properties),
            ],
        ));
    }
    let shown_end = if results.is_empty() {
        range_start
    } else {
        range_start + results.len() - 1
    };
    Ok(store_response(
        1,
        results,
        &format!("{range_start}-{shown_end}"),
        total,
    ))
}

/// Extracts the Nth (1-based) attachment's decoded bytes + content
/// type from a stored message, matching the order `ParsedMime`
/// reports attachment metadata in.
fn extract_attachment(raw: &[u8], index: usize) -> Option<(Vec<u8>, String)> {
    use mail_parser::MimeHeaders as _;
    if index == 0 {
        return None;
    }
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let part = parsed.attachments().nth(index - 1)?;
    let content_type = part.content_type().map_or_else(
        || "application/octet-stream".to_string(),
        |ct| match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub),
            None => ct.ctype().to_string(),
        },
    );
    Some((part.contents().to_vec(), content_type))
}

/// `ItemOperations` command: Fetch an attachment by `FileReference`
/// (from Sync/Search attachment metadata), or a whole item by
/// `CollectionId`+`ServerId` / Search `LongId`. `EmptyFolderContents`
/// is not implemented (answered with status 9, nothing deleted).
async fn item_operations_cmd<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    doc: Option<&Element>,
) -> CmdResult {
    let Some(doc) = doc else {
        return Err((
            StatusCode::BAD_REQUEST,
            "ItemOperations requires a WBXML body".into(),
        ));
    };
    let mut responses = Vec::new();
    for child in &doc.children {
        if child.page != item_operations::PAGE {
            continue;
        }
        match child.token {
            item_operations::FETCH => {
                responses.push(item_fetch(state, account, child).await);
            }
            item_operations::EMPTY_FOLDER_CONTENTS => {
                responses.push(Element::new(
                    item_operations::PAGE,
                    item_operations::EMPTY_FOLDER_CONTENTS,
                    vec![Element::text(
                        item_operations::PAGE,
                        item_operations::STATUS,
                        "9",
                    )],
                ));
            }
            _ => {}
        }
    }
    Ok(Element::new(
        item_operations::PAGE,
        item_operations::ITEM_OPERATIONS,
        vec![
            Element::text(item_operations::PAGE, item_operations::STATUS, "1"),
            Element::new(item_operations::PAGE, item_operations::RESPONSE, responses),
        ],
    ))
}

async fn item_fetch<S: MailStore>(
    state: &ActiveSyncState<S>,
    account: &str,
    fetch: &Element,
) -> Element {
    let store_name = fetch
        .child_text(item_operations::PAGE, item_operations::STORE)
        .unwrap_or("Mailbox")
        .to_string();
    let file_ref = fetch
        .child_text(airsync_base::PAGE, airsync_base::FILE_REFERENCE)
        .map(str::to_string);
    let long_id = fetch
        .child_text(search::PAGE, search::LONG_ID)
        .map(str::to_string);
    let collection_id = fetch
        .child_text(airsync::PAGE, airsync::COLLECTION_ID)
        .map(str::to_string);
    let server_id = fetch
        .child_text(airsync::PAGE, airsync::SERVER_ID)
        .map(str::to_string);
    let fail = |status: u32| {
        let mut children = vec![
            Element::text(
                item_operations::PAGE,
                item_operations::STATUS,
                status.to_string(),
            ),
            Element::text(
                item_operations::PAGE,
                item_operations::STORE,
                store_name.clone(),
            ),
        ];
        if let Some(fr) = &file_ref {
            children.push(Element::text(
                airsync_base::PAGE,
                airsync_base::FILE_REFERENCE,
                fr.clone(),
            ));
        }
        if let Some(cid) = &collection_id {
            children.push(Element::text(
                airsync::PAGE,
                airsync::COLLECTION_ID,
                cid.clone(),
            ));
        }
        if let Some(sid) = &server_id {
            children.push(Element::text(
                airsync::PAGE,
                airsync::SERVER_ID,
                sid.clone(),
            ));
        }
        Element::new(item_operations::PAGE, item_operations::FETCH, children)
    };
    if !store_name.eq_ignore_ascii_case("Mailbox") {
        return fail(9); // store unknown / unsupported
    }
    // Attachment fetch: FileReference = "{mailbox_id}:{uid}:{index}".
    if let Some(fr) = &file_ref {
        let parts: Vec<&str> = fr.split(':').collect();
        let parsed = match parts.as_slice() {
            [mb, uid, idx] => match (
                Uuid::parse_str(mb),
                uid.parse::<u32>(),
                idx.parse::<usize>(),
            ) {
                (Ok(mb), Ok(uid), Ok(idx)) => Some((mb, uid, idx)),
                _ => None,
            },
            _ => None,
        };
        let Some((mailbox_id, uid, index)) = parsed else {
            return fail(3); // invalid combination of IDs
        };
        let Ok(raw) = state.store.get_message_body(account, mailbox_id, uid).await else {
            return fail(6); // item not found
        };
        let Some((bytes, content_type)) = extract_attachment(&raw, index) else {
            return fail(6);
        };
        let total = bytes.len();
        // Optional byte Range in Options ("start-end", inclusive).
        let range = fetch
            .child(item_operations::PAGE, item_operations::OPTIONS)
            .and_then(|o| o.child_text(item_operations::PAGE, item_operations::RANGE))
            .and_then(|r| {
                let (a, b) = r.split_once('-')?;
                Some((
                    a.trim().parse::<usize>().ok()?,
                    b.trim().parse::<usize>().ok()?,
                ))
            });
        let (slice, range_text) = match range {
            Some((start, end)) if start < total => {
                let end = end.min(total - 1);
                (bytes[start..=end].to_vec(), format!("{start}-{end}"))
            }
            Some(_) => return fail(8), // invalid byte-range
            None => (bytes, format!("0-{}", total.saturating_sub(1))),
        };
        let mut data = Element::empty(item_operations::PAGE, item_operations::DATA);
        data.opaque = Some(slice);
        return Element::new(
            item_operations::PAGE,
            item_operations::FETCH,
            vec![
                Element::text(item_operations::PAGE, item_operations::STATUS, "1"),
                Element::text(item_operations::PAGE, item_operations::STORE, store_name),
                Element::text(airsync_base::PAGE, airsync_base::FILE_REFERENCE, fr.clone()),
                Element::new(
                    item_operations::PAGE,
                    item_operations::PROPERTIES,
                    vec![
                        Element::text(airsync_base::PAGE, airsync_base::CONTENT_TYPE, content_type),
                        Element::text(
                            airsync_base::PAGE,
                            airsync_base::ESTIMATED_DATA_SIZE,
                            total.to_string(),
                        ),
                        data,
                    ],
                ),
                Element::text(item_operations::PAGE, item_operations::RANGE, range_text),
                Element::text(
                    item_operations::PAGE,
                    item_operations::TOTAL,
                    total.to_string(),
                ),
            ],
        );
    }
    // Whole-item fetch by CollectionId+ServerId or Search LongId.
    let ids = match (&collection_id, &server_id, &long_id) {
        (Some(cid), Some(sid), _) => Some((cid.clone(), sid.clone())),
        (_, _, Some(long)) => long
            .rsplit_once(':')
            .map(|(cid, sid)| (cid.to_string(), sid.to_string())),
        _ => None,
    };
    let Some((cid, sid)) = ids else {
        return fail(3);
    };
    let (Ok(mailbox_id), Ok(uid)) = (Uuid::parse_str(&cid), sid.parse::<u32>()) else {
        return fail(3);
    };
    let Ok(stored) = state.store.get_message(account, mailbox_id, uid).await else {
        return fail(6);
    };
    let pref = BodyPref {
        kind: 1,
        truncation: DEFAULT_TRUNCATION,
    };
    let mut properties = vec![
        Element::text(airsync::PAGE, airsync::CLASS, "Email"),
        Element::text(airsync::PAGE, airsync::COLLECTION_ID, cid),
        Element::text(airsync::PAGE, airsync::SERVER_ID, sid),
    ];
    properties.extend(
        application_data(
            &stored.meta,
            &stored.body,
            &pref,
            &format!("{mailbox_id}:{uid}"),
        )
        .children,
    );
    Element::new(
        item_operations::PAGE,
        item_operations::FETCH,
        vec![
            Element::text(item_operations::PAGE, item_operations::STATUS, "1"),
            Element::text(item_operations::PAGE, item_operations::STORE, store_name),
            Element::new(
                item_operations::PAGE,
                item_operations::PROPERTIES,
                properties,
            ),
        ],
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// POX Autodiscover: returns the `MobileSync` (`ActiveSync`) server URL
/// for the requested mailbox. Credentials, when supplied, are
/// verified; the response itself only reveals the server URL.
async fn post_autodiscover<S: MailStore>(
    State(state): State<ActiveSyncState<S>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if headers.contains_key(header::AUTHORIZATION) && authenticate(&state, &headers).await.is_none()
    {
        return unauthorized();
    }
    let request = String::from_utf8_lossy(&body);
    let email = extract_xml_text(&request, "EMailAddress")
        .or_else(|| extract_xml_text(&request, "EmailAddress"))
        .unwrap_or_default();
    let base = if let Some(url) = &state.public_url {
        url.trim_end_matches('/').to_string()
    } else {
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("localhost");
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("https");
        format!("{proto}://{host}")
    };
    let server_url = format!("{base}/Microsoft-Server-ActiveSync");
    let display_name = if email.is_empty() {
        "dovecrate".to_string()
    } else {
        email.clone()
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">\n\
         <Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006\">\n\
         <Culture>en:en</Culture>\n\
         <User><DisplayName>{}</DisplayName><EMailAddress>{}</EMailAddress></User>\n\
         <Action><Settings><Server><Type>MobileSync</Type><Url>{}</Url><Name>{}</Name></Server></Settings></Action>\n\
         </Response>\n</Autodiscover>\n",
        xml_escape(&display_name),
        xml_escape(&email),
        xml_escape(&server_url),
        xml_escape(&server_url),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        xml,
    )
        .into_response()
}

fn extract_xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

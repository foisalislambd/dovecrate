//! Real JMAP (RFC 8620 Core / RFC 8621 Mail / Submission) HTTP API server powered by axum.
//!
//! Exposes:
//! - GET /.well-known/jmap — JMAP Session object discovery
//! - POST /jmap — Batch method execution with RFC 8620 back-references (#resultOf)
//!   supporting Core/echo, Mailbox/get, Mailbox/set, Mailbox/changes, Quota/get
//!   (RFC 9425, real stored usage), Email/get,
//!   Email/query (backed by Tantivy FTS), Email/set, Email/changes, Thread/get,
//!   and EmailSubmission/set.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::fts::{FtsIndex, FtsQuery};
use crate::store::{
    AppendRequest, BlobStore, Flag, FlagOperation, FlagUpdate, MailStore, MailboxId,
    MemoryBlobStore, MessageMeta, MetricProtocol, MetricsRegistry, ParsedMime, Protocol,
    StoreError, StoreEvent, DEFAULT_QUOTA_BYTES,
};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Maximum size of a single JMAP blob upload (25 MiB); larger uploads get HTTP 413.
pub const MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;
/// Maximum combined size of all attachments on one created email (25 MiB).
pub const MAX_ATTACHMENT_TOTAL_BYTES: usize = 25 * 1024 * 1024;

/// JMAP capability URNs.
pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
pub const CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";
/// RFC 9425 JMAP Quotas capability.
pub const CAP_QUOTA: &str = "urn:ietf:params:jmap:quota";

/// Outbound message payload handed to a `SubmissionTransport` by EmailSubmission/set.
#[derive(Debug, Clone)]
pub struct SubmissionRequest {
    pub account: String,
    pub email_id: Uuid,
    pub from: String,
    pub rcpt_to: Vec<String>,
    pub raw_message: Bytes,
}

/// Async outbound mail transport invoked by JMAP EmailSubmission/set (e.g. wired to mxwire).
#[async_trait]
pub trait SubmissionTransport: Send + Sync + std::fmt::Debug {
    /// Sends the outbound RFC 5322 message and returns a transport queue/message ID.
    async fn send(&self, req: SubmissionRequest) -> Result<String, String>;
}

/// Shared application state for the JMAP axum router.
#[derive(Debug)]
pub struct JmapState<S: MailStore> {
    pub store: Arc<S>,
    pub fts: Option<Arc<FtsIndex>>,
    pub base_url: String,
    pub blobs: Arc<MemoryBlobStore>,
    pub submission_transport: Option<Arc<dyn SubmissionTransport>>,
    pub metrics: Arc<MetricsRegistry>,
    /// Shared secret for trusted service callers (mailox provisioning).
    /// `None`/empty disables service auth entirely.
    pub service_secret: Option<Arc<str>>,
}

impl<S: MailStore> JmapState<S> {
    /// Creates a new JMAP state with an in-memory blob upload store.
    pub fn new(store: Arc<S>, fts: Option<Arc<FtsIndex>>, base_url: impl Into<String>) -> Self {
        Self {
            store,
            fts,
            base_url: base_url.into(),
            blobs: Arc::new(MemoryBlobStore::new()),
            submission_transport: None,
            metrics: MetricsRegistry::new(),
            service_secret: None,
        }
    }

    /// Attaches an outbound `SubmissionTransport` for `EmailSubmission/set`.
    #[must_use]
    pub fn with_submission_transport(mut self, transport: Arc<dyn SubmissionTransport>) -> Self {
        self.submission_transport = Some(transport);
        self
    }

    /// Enables service auth: `Authorization: Bearer <secret>` plus
    /// `X-Dovecrate-Account: user@example.com` acts as that account
    /// (provisioning it with default mailboxes if missing), bypassing the
    /// per-protocol toggles. Intended for mailox on the internal network;
    /// never expose the secret to end users.
    #[must_use]
    pub fn with_service_secret(mut self, secret: Option<String>) -> Self {
        self.service_secret = secret
            .filter(|s| !s.is_empty())
            .map(|s| Arc::from(s.as_str()));
        self
    }

    /// Attaches a shared `MetricsRegistry` exposed on `GET /metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
        self.metrics = metrics;
        self
    }
}

impl<S: MailStore> Clone for JmapState<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            fts: self.fts.clone(),
            base_url: self.base_url.clone(),
            blobs: Arc::clone(&self.blobs),
            submission_transport: self.submission_transport.clone(),
            metrics: Arc::clone(&self.metrics),
            service_secret: self.service_secret.clone(),
        }
    }
}

/// Builds an axum Router exposing `/healthz`, `/metrics`, `/.well-known/jmap`, `/jmap`,
/// blob upload/download, and `EventSource` push.
pub fn router<S: MailStore + 'static>(state: JmapState<S>) -> Router {
    Router::new()
        .route("/healthz", get(get_healthz::<S>))
        .route("/metrics", get(get_metrics::<S>))
        .route("/.well-known/jmap", get(get_session::<S>))
        .route("/jmap", post(post_jmap::<S>))
        .route(
            "/jmap/upload/:account_id",
            post(upload_blob::<S>).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        .route(
            "/jmap/upload/:account_id/",
            post(upload_blob::<S>).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        .route(
            "/jmap/download/:account_id/:blob_id/:name",
            get(download_blob::<S>),
        )
        .route("/jmap/events", get(event_source::<S>))
        .route("/jmap/events/", get(event_source::<S>))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapRequest {
    #[allow(dead_code)]
    using: Vec<String>,
    method_calls: Vec<(String, Value, String)>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JmapResponse {
    method_responses: Vec<(String, Value, String)>,
    session_state: String,
}

/// Header naming the account a service-authenticated request acts as.
pub const SERVICE_ACCOUNT_HEADER: &str = "x-dovecrate-account";

fn secret_matches(expected: &str, presented: &str) -> bool {
    use sha2::{Digest, Sha256};
    // Compare digests so length/content timing does not leak the secret.
    Sha256::digest(expected.as_bytes()) == Sha256::digest(presented.as_bytes())
}

/// Authenticates a JMAP request, returning the account it acts as.
/// Two paths: (1) mailbox Basic auth, subject to the `jmap_access` toggle;
/// (2) service auth (`Bearer <service_secret>` + `X-Dovecrate-Account`),
/// which provisions the account (default mailboxes incl. INBOX, unusable
/// random password until mailox syncs the real Argon2 hash) if missing.
async fn authenticate<S: MailStore>(state: &JmapState<S>, headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if let Some(presented) = auth.strip_prefix("Bearer ") {
        let expected = state.service_secret.as_deref()?;
        if !secret_matches(expected, presented.trim()) {
            return None;
        }
        let account = headers
            .get(SERVICE_ACCOUNT_HEADER)?
            .to_str()
            .ok()?
            .trim()
            .to_ascii_lowercase();
        if !account.contains('@') || account.len() > 320 {
            return None;
        }
        let known = state
            .store
            .list_accounts()
            .await
            .is_ok_and(|list| list.iter().any(|a| a.eq_ignore_ascii_case(&account)));
        if known {
            // Webmail path for existing accounts: backfill any missing
            // special-use mailboxes before Mailbox/get is served.
            let _ = state.store.ensure_special_mailboxes(&account).await;
        } else {
            state
                .store
                .ensure_account(&account, &Uuid::new_v4().to_string(), DEFAULT_QUOTA_BYTES)
                .await
                .ok()?;
        }
        return Some(account);
    }
    let b64 = auth.strip_prefix("Basic ")?;
    let decoded = BASE64.decode(b64.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (user, pass) = pair.split_once(':')?;
    if state
        .store
        .authenticate_for(user, pass, Protocol::Jmap)
        .await
        .unwrap_or(false)
    {
        Some(user.to_ascii_lowercase())
    } else {
        None
    }
}

async fn compute_account_state<S: MailStore>(store: &S, account: &str) -> u64 {
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    mailboxes
        .iter()
        .map(|m| m.highest_modseq)
        .sum::<u64>()
        .max(1)
}

async fn get_session<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(account) = authenticate(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };

    let base = state.base_url.trim_end_matches('/');
    let acc_state = compute_account_state(&*state.store, &account).await;
    let body = json!({
        "capabilities": {
            CAP_CORE: {
                "maxSizeUpload": MAX_UPLOAD_BYTES,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": 10_485_760,
                "maxConcurrentRequests": 8,
                "maxCallsInRequest": 32,
                "maxObjectsInGet": 500,
                "maxObjectsInSet": 500,
                "collationAlgorithms": ["i;ascii-casemap"]
            },
            CAP_MAIL: {
                "maxMailboxesPerEmail": 1,
                "maxMailboxDepth": 10,
                "maxSizeMailboxName": 255,
                "maxSizeAttachmentsPerEmail": MAX_ATTACHMENT_TOTAL_BYTES,
                "emailQuerySortOptions": ["receivedAt", "size"],
                "mayCreateTopLevelMailbox": true
            },
            CAP_SUBMISSION: {
                "maxDelayedSend": 0,
                "submissionExtensions": {}
            },
            CAP_QUOTA: {}
        },
        "accounts": {
            account.clone(): {
                "name": account,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    CAP_MAIL: {},
                    CAP_SUBMISSION: {},
                    CAP_QUOTA: {}
                }
            }
        },
        "primaryAccounts": {
            CAP_MAIL: account,
            CAP_SUBMISSION: account,
            CAP_QUOTA: account
        },
        "username": account,
        "apiUrl": format!("{base}/jmap"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/events/"),
        "state": acc_state.to_string()
    });

    (StatusCode::OK, Json(body)).into_response()
}

async fn get_healthz<S: MailStore>(State(_state): State<JmapState<S>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "dovecrate",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn get_metrics<S: MailStore>(State(state): State<JmapState<S>>) -> impl IntoResponse {
    let fts_docs = state.fts.as_deref().map(FtsIndex::num_docs);
    let body = state.metrics.render_prometheus(fts_docs);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn post_jmap<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
    Json(req): Json<JmapRequest>,
) -> impl IntoResponse {
    let _session_guard = state.metrics.track_session(MetricProtocol::Jmap);
    let Some(account) = authenticate(&state, &headers).await else {
        state.metrics.record_auth(MetricProtocol::Jmap, false);
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };

    state.metrics.record_auth(MetricProtocol::Jmap, true);
    let mut responses: Vec<(String, Value, String)> = Vec::with_capacity(req.method_calls.len());

    for (method, raw_args, call_id) in req.method_calls {
        let args = resolve_back_references(raw_args, &responses);
        debug!(%method, %call_id, "JMAP method call");

        let (resp_name, resp_val) = match method.as_str() {
            "Core/echo" => ("Core/echo".to_string(), args),
            "Mailbox/get" => (
                "Mailbox/get".to_string(),
                handle_mailbox_get(&*state.store, &account, &args).await,
            ),
            "Mailbox/set" => (
                "Mailbox/set".to_string(),
                handle_mailbox_set(&*state.store, &account, &args).await,
            ),
            "Mailbox/changes" => (
                "Mailbox/changes".to_string(),
                handle_mailbox_changes(&*state.store, &account, &args).await,
            ),
            "Quota/get" => (
                "Quota/get".to_string(),
                handle_quota_get(&*state.store, &account, &args).await,
            ),
            "Email/query" => (
                "Email/query".to_string(),
                handle_email_query(&*state.store, state.fts.as_deref(), &account, &args).await,
            ),
            "Email/get" => (
                "Email/get".to_string(),
                handle_email_get(&*state.store, &account, &args).await,
            ),
            "Email/set" => (
                "Email/set".to_string(),
                handle_email_set(
                    &*state.store,
                    state.fts.as_deref(),
                    &state.blobs,
                    &account,
                    &args,
                )
                .await,
            ),
            "Email/changes" => (
                "Email/changes".to_string(),
                handle_email_changes(&*state.store, &account, &args).await,
            ),
            "Email/queryChanges" => (
                "Email/queryChanges".to_string(),
                handle_email_query_changes(&*state.store, state.fts.as_deref(), &account, &args)
                    .await,
            ),
            "Email/import" => (
                "Email/import".to_string(),
                handle_email_import(
                    &*state.store,
                    state.fts.as_deref(),
                    &state.blobs,
                    &account,
                    &args,
                )
                .await,
            ),
            "Identity/get" => (
                "Identity/get".to_string(),
                handle_identity_get(&*state.store, &account, &args).await,
            ),
            "Thread/get" => (
                "Thread/get".to_string(),
                handle_thread_get(&*state.store, &account, &args).await,
            ),
            "EmailSubmission/set" => (
                "EmailSubmission/set".to_string(),
                handle_email_submission_set(
                    &*state.store,
                    state.submission_transport.as_deref(),
                    &state.blobs,
                    &account,
                    &args,
                )
                .await,
            ),
            other => (
                "error".to_string(),
                json!({
                    "type": "unknownMethod",
                    "description": format!("unsupported method: {other}")
                }),
            ),
        };
        responses.push((resp_name, resp_val, call_id));
    }

    let acc_state = compute_account_state(&*state.store, &account).await;
    (
        StatusCode::OK,
        Json(JmapResponse {
            method_responses: responses,
            session_state: acc_state.to_string(),
        }),
    )
        .into_response()
}

/// Resolves RFC 8620 section 3.7 back-references (#prop -> { resultOf, name, path }).
fn resolve_back_references(args: Value, prev: &[(String, Value, String)]) -> Value {
    let Value::Object(obj) = args else {
        return args;
    };
    let mut resolved = Map::new();
    for (k, v) in obj {
        if let Some(real_key) = k.strip_prefix('#') {
            let result_of = v.get("resultOf").and_then(Value::as_str);
            let name = v.get("name").and_then(Value::as_str);
            let path = v.get("path").and_then(Value::as_str);
            if let (Some(call_id), Some(method_name), Some(ptr)) = (result_of, name, path) {
                if let Some((_, resp_val, _)) = prev
                    .iter()
                    .find(|(m, _, id)| id == call_id && m == method_name)
                {
                    if let Some(target) = resolve_jmap_pointer(resp_val, ptr) {
                        resolved.insert(real_key.to_string(), target);
                        continue;
                    }
                }
            }
        }
        resolved.insert(k, resolve_back_references(v, prev));
    }
    Value::Object(resolved)
}

fn resolve_jmap_pointer(val: &Value, pointer: &str) -> Option<Value> {
    if let Some(v) = val.pointer(pointer) {
        return Some(v.clone());
    }
    // Support simple wildcard pointers like "/list/*/id"
    let segments: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    if let Some(star_pos) = segments.iter().position(|&s| s == "*") {
        let prefix = format!("/{}", segments[..star_pos].join("/"));
        let rest = &segments[star_pos + 1..];
        let arr = val.pointer(&prefix)?.as_array()?;
        let mut out = Vec::new();
        for item in arr {
            let mut cur = item;
            let mut ok = true;
            for seg in rest {
                if let Some(next) = cur.get(*seg) {
                    cur = next;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(cur.clone());
            }
        }
        return Some(Value::Array(out));
    }
    None
}

async fn handle_mailbox_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    let mut list = Vec::new();
    let mut found_ids = BTreeSet::new();

    for mb in mailboxes {
        let id_str = mb.id.to_string();
        if let Some(ref wanted) = filter_ids {
            if !wanted.contains(&id_str) {
                continue;
            }
        }
        found_ids.insert(id_str.clone());
        let st = store
            .mailbox_status(account, mb.id)
            .await
            .unwrap_or_default();
        list.push(json!({
            "id": id_str,
            "name": mb.name,
            "parentId": Value::Null,
            "role": mb.special_use.map(crate::store::SpecialUse::jmap_role),
            "totalEmails": st.messages,
            "unreadEmails": st.unseen,
            "totalThreads": st.messages,
            "unreadThreads": st.unseen,
            "isSubscribed": mb.subscribed
        }));
    }

    let not_found: Vec<String> = filter_ids
        .unwrap_or_default()
        .into_iter()
        .filter(|id| !found_ids.contains(id))
        .collect();
    let state = compute_account_state(store, account).await.to_string();

    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

/// RFC 9425 `Quota/get`: one account-scope octets quota whose `used`
/// is computed by the store from the messages actually stored, so
/// webmail quota displays show real usage.
async fn handle_quota_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let quota = store.get_quota(account).await.unwrap_or_default();
    let quota_id = "account-octets";
    let wanted: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });
    let (list, not_found) = match &wanted {
        None => (vec![quota_object(quota_id, &quota)], Vec::new()),
        Some(ids) => {
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                if id == quota_id {
                    list.push(quota_object(quota_id, &quota));
                } else {
                    not_found.push(id.clone());
                }
            }
            (list, not_found)
        }
    };
    json!({
        "accountId": account,
        "state": quota.used_bytes.to_string(),
        "list": list,
        "notFound": not_found
    })
}

fn quota_object(id: &str, quota: &crate::store::QuotaUsage) -> Value {
    json!({
        "id": id,
        "resourceType": "octets",
        "used": quota.used_bytes,
        "hardLimit": quota.limit_bytes,
        "scope": "account",
        "name": "Account storage",
        "description": format!(
            "{} messages stored; usage computed from stored message sizes",
            quota.message_count
        )
    })
}

async fn handle_mailbox_set<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut updated = Map::new();
    let mut destroyed = Vec::new();
    let mut not_created = Map::new();
    let mut not_updated = Map::new();
    let mut not_destroyed = Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let Some(name) = spec.get("name").and_then(Value::as_str) else {
                not_created.insert(
                    client_id.clone(),
                    json!({"type": "invalidProperties", "description": "missing name"}),
                );
                continue;
            };
            let role = match spec.get("role") {
                None | Some(Value::Null) => None,
                Some(Value::String(r)) => {
                    if let Some(su) = crate::store::SpecialUse::from_jmap_role(r) {
                        Some(su)
                    } else {
                        not_created.insert(
                                client_id.clone(),
                                json!({"type": "invalidProperties", "description": format!("unknown mailbox role {r}")}),
                            );
                        continue;
                    }
                }
                Some(_) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "invalidProperties", "description": "role must be a string or null"}),
                    );
                    continue;
                }
            };
            match store.create_mailbox(account, name, role).await {
                Ok(mb) => {
                    created.insert(client_id.clone(), json!({"id": mb.id.to_string()}));
                }
                Err(e) => {
                    // Duplicate folder (e.g. mailox re-provisioning INBOX
                    // that account creation already made) is the JMAP
                    // `alreadyExists` SetError, so provisioning clients
                    // can treat it as idempotent success.
                    let kind = if matches!(e, StoreError::MailboxAlreadyExists(_)) {
                        "alreadyExists"
                    } else {
                        "invalidArguments"
                    };
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": kind, "description": e.to_string()}),
                    );
                }
            }
        }
    }

    if let Some(update_map) = args.get("update").and_then(Value::as_object) {
        for (id_str, patch) in update_map {
            let Ok(mb_id) = Uuid::parse_str(id_str) else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(mb) = store.get_mailbox_by_id(account, mb_id).await else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let mut cur_name = mb.name.clone();
            if let Some(new_name) = patch.get("name").and_then(Value::as_str) {
                if let Err(e) = store.rename_mailbox(account, &cur_name, new_name).await {
                    not_updated.insert(
                        id_str.clone(),
                        json!({"type": "invalidProperties", "description": e.to_string()}),
                    );
                    continue;
                }
                cur_name = new_name.to_string();
            }
            if let Some(role_val) = patch.get("role") {
                let new_role = match role_val {
                    Value::Null => None,
                    Value::String(r) => {
                        if let Some(su) = crate::store::SpecialUse::from_jmap_role(r) {
                            Some(su)
                        } else {
                            not_updated.insert(
                                id_str.clone(),
                                json!({"type": "invalidProperties", "description": format!("unknown mailbox role {r}")}),
                            );
                            continue;
                        }
                    }
                    _ => {
                        not_updated.insert(
                            id_str.clone(),
                            json!({"type": "invalidProperties", "description": "role must be a string or null"}),
                        );
                        continue;
                    }
                };
                if let Err(e) = store
                    .set_mailbox_special_use(account, &cur_name, new_role)
                    .await
                {
                    not_updated.insert(
                        id_str.clone(),
                        json!({"type": "invalidProperties", "description": e.to_string()}),
                    );
                    continue;
                }
            }
            if let Some(sub) = patch.get("isSubscribed").and_then(Value::as_bool) {
                let _ = store.set_subscribed(account, &cur_name, sub).await;
            }
            updated.insert(id_str.clone(), Value::Null);
        }
    }

    if let Some(destroy_arr) = args.get("destroy").and_then(Value::as_array) {
        for id_val in destroy_arr {
            let Some(id_str) = id_val.as_str() else {
                continue;
            };
            let Ok(mb_id) = Uuid::parse_str(id_str) else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(mb) = store.get_mailbox_by_id(account, mb_id).await else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            match store.delete_mailbox(account, &mb.name).await {
                Ok(()) => destroyed.push(id_str.to_string()),
                Err(e) => {
                    not_destroyed.insert(
                        id_str.to_string(),
                        json!({"type": "mailboxHasEmail", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed
    })
}

async fn handle_mailbox_changes<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let since_state = args
        .get("sinceState")
        .and_then(Value::as_str)
        .unwrap_or("0")
        .to_string();
    let new_state = compute_account_state(store, account).await.to_string();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    let updated: Vec<String> = if since_state == new_state {
        Vec::new()
    } else {
        mailboxes.into_iter().map(|m| m.id.to_string()).collect()
    };

    json!({
        "accountId": account,
        "oldState": since_state,
        "newState": new_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": updated,
        "destroyed": [],
        "updatedProperties": null
    })
}

async fn handle_email_query<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    account: &str,
    args: &Value,
) -> Value {
    let filter = args.get("filter").and_then(Value::as_object);
    let in_mailbox: Option<MailboxId> = filter
        .and_then(|f| f.get("inMailbox"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    let text_filter = filter
        .and_then(|f| {
            f.get("text")
                .or_else(|| f.get("body"))
                .or_else(|| f.get("subject"))
                .or_else(|| f.get("from"))
        })
        .and_then(Value::as_str);
    let has_keyword = filter
        .and_then(|f| f.get("hasKeyword"))
        .and_then(Value::as_str);
    let not_keyword = filter
        .and_then(|f| f.get("notKeyword"))
        .and_then(Value::as_str);

    let position = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;

    // Collect candidate messages across target mailbox(es)
    let target_mailboxes: Vec<MailboxId> = if let Some(mb_id) = in_mailbox {
        vec![mb_id]
    } else {
        store
            .list_mailboxes(account)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect()
    };

    let mut fts_matches: Option<BTreeSet<(MailboxId, u32)>> = None;
    if let (Some(text), Some(index)) = (text_filter, fts) {
        let mut q = FtsQuery::new(account, text).with_limit(500);
        if let Some(mb_id) = in_mailbox {
            q = q.in_mailbox(mb_id);
        }
        if let Ok(hits) = index.search(&q) {
            fts_matches = Some(hits.into_iter().map(|h| (h.mailbox_id, h.uid)).collect());
        }
    }

    let mut matched: Vec<MessageMeta> = Vec::new();
    for mb_id in target_mailboxes {
        let msgs = store
            .list_messages(account, mb_id)
            .await
            .unwrap_or_default();
        for m in msgs {
            if let Some(ref fts_set) = fts_matches {
                if !fts_set.contains(&(m.mailbox_id, m.uid)) {
                    continue;
                }
            } else if let Some(needle) = text_filter {
                let n = needle.to_ascii_lowercase();
                if !m.headers.subject.to_ascii_lowercase().contains(&n)
                    && !m.headers.from.to_ascii_lowercase().contains(&n)
                {
                    continue;
                }
            }
            if let Some(kw) = has_keyword {
                if !m.flags.iter().any(|f| f.as_jmap_keyword() == kw) {
                    continue;
                }
            }
            if let Some(kw) = not_keyword {
                if m.flags.iter().any(|f| f.as_jmap_keyword() == kw) {
                    continue;
                }
            }
            matched.push(m);
        }
    }

    matched.sort_by_key(|m| std::cmp::Reverse(m.internal_date));
    let total = matched.len();
    let ids: Vec<String> = matched
        .into_iter()
        .skip(position)
        .take(limit)
        .map(|m| m.id.to_string())
        .collect();
    let state = compute_account_state(store, account).await.to_string();

    json!({
        "accountId": account,
        "queryState": state,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
        "total": total
    })
}

async fn handle_email_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    if let Some(ids) = filter_ids {
        for id_str in ids {
            let Ok(msg_id) = Uuid::parse_str(&id_str) else {
                not_found.push(id_str);
                continue;
            };
            match store.get_message_by_id(account, msg_id).await {
                Ok(stored) => list.push(format_jmap_email(&stored.meta, &stored.body)),
                Err(_) => not_found.push(id_str),
            }
        }
    } else {
        let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
        for mb in mailboxes {
            let msgs = store
                .list_messages(account, mb.id)
                .await
                .unwrap_or_default();
            for m in msgs {
                if let Ok(raw) = store.get_message_body(account, mb.id, m.uid).await {
                    list.push(format_jmap_email(&m, &raw));
                }
            }
        }
    }

    let state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

async fn handle_email_set<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    blobs: &MemoryBlobStore,
    account: &str,
    args: &Value,
) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut updated = Map::new();
    let mut destroyed = Vec::new();
    let mut not_created = Map::new();
    let mut not_updated = Map::new();
    let mut not_destroyed = Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let target_mb_name = if let Some(mb_ids) =
                spec.get("mailboxIds").and_then(Value::as_object)
            {
                if let Some(first_id) = mb_ids.keys().next().and_then(|s| Uuid::parse_str(s).ok()) {
                    store
                        .get_mailbox_by_id(account, first_id)
                        .await
                        .map_or_else(|_| "Drafts".to_string(), |m| m.name)
                } else {
                    "Drafts".to_string()
                }
            } else {
                "Drafts".to_string()
            };

            let mut flags = BTreeSet::new();
            if let Some(kw_map) = spec.get("keywords").and_then(Value::as_object) {
                for (kw, enabled) in kw_map {
                    if enabled.as_bool().unwrap_or(false) {
                        flags.insert(jmap_keyword_to_flag(kw));
                    }
                }
            }

            let raw = match build_raw_email(store, blobs, account, spec).await {
                Ok(raw) => raw,
                Err(err) => {
                    // e.g. blobNotFound / attachments too large: create nothing.
                    not_created.insert(client_id.clone(), err);
                    continue;
                }
            };

            match store
                .append_message(AppendRequest {
                    account: account.to_string(),
                    mailbox: target_mb_name,
                    raw: raw.clone(),
                    flags,
                    internal_date: None,
                })
                .await
            {
                Ok(meta) => {
                    if let Some(index) = fts {
                        let _ = index.index_raw_message(account, meta.mailbox_id, meta.uid, &raw);
                    }
                    created.insert(
                        client_id.clone(),
                        json!({
                            "id": meta.id.to_string(),
                            "blobId": meta.blob_id,
                            "threadId": compute_thread_id(&meta),
                            "size": meta.size
                        }),
                    );
                }
                Err(e) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "invalidProperties", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    if let Some(update_map) = args.get("update").and_then(Value::as_object) {
        for (id_str, patch) in update_map {
            let Ok(msg_id) = Uuid::parse_str(id_str) else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(stored) = store.get_message_by_id(account, msg_id).await else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };

            // Update keywords if provided
            if let Some(kw_obj) = patch.get("keywords").and_then(Value::as_object) {
                let flags: BTreeSet<Flag> = kw_obj
                    .iter()
                    .filter(|(_, v)| v.as_bool().unwrap_or(false))
                    .map(|(k, _)| jmap_keyword_to_flag(k))
                    .collect();
                let _ = store
                    .update_flags(
                        account,
                        stored.meta.mailbox_id,
                        &[stored.meta.uid],
                        FlagUpdate {
                            operation: FlagOperation::Set,
                            flags,
                        },
                    )
                    .await;
            }

            // Support JSON Pointer keyword patches like "keywords/$seen": true
            if let Some(patch_obj) = patch.as_object() {
                let mut add_flags = BTreeSet::new();
                let mut remove_flags = BTreeSet::new();
                for (k, v) in patch_obj {
                    if let Some(kw) = k.strip_prefix("keywords/") {
                        if v.as_bool() == Some(true) {
                            add_flags.insert(jmap_keyword_to_flag(kw));
                        } else {
                            remove_flags.insert(jmap_keyword_to_flag(kw));
                        }
                    }
                }
                if !add_flags.is_empty() {
                    let _ = store
                        .update_flags(
                            account,
                            stored.meta.mailbox_id,
                            &[stored.meta.uid],
                            FlagUpdate {
                                operation: FlagOperation::Add,
                                flags: add_flags,
                            },
                        )
                        .await;
                }
                if !remove_flags.is_empty() {
                    let _ = store
                        .update_flags(
                            account,
                            stored.meta.mailbox_id,
                            &[stored.meta.uid],
                            FlagUpdate {
                                operation: FlagOperation::Remove,
                                flags: remove_flags,
                            },
                        )
                        .await;
                }
            }

            // Move mailbox if mailboxIds provided, either as a whole
            // object or as JSON-pointer patches ("mailboxIds/<id>":
            // true adds, null/false removes) — the form clients use
            // in onSuccessUpdateEmail to file a sent message in Sent
            // and remove it from Drafts. A message lives in one
            // mailbox here, so adding another mailbox is a move.
            let mut added_mailboxes: Vec<Uuid> = Vec::new();
            if let Some(mb_obj) = patch.get("mailboxIds").and_then(Value::as_object) {
                added_mailboxes.extend(
                    mb_obj
                        .iter()
                        .filter(|(_, v)| v.as_bool().unwrap_or(false))
                        .filter_map(|(k, _)| Uuid::parse_str(k).ok()),
                );
            }
            if let Some(patch_obj) = patch.as_object() {
                added_mailboxes.extend(patch_obj.iter().filter_map(|(k, v)| {
                    let id = k.strip_prefix("mailboxIds/")?;
                    if v.as_bool() == Some(true) {
                        Uuid::parse_str(id).ok()
                    } else {
                        None
                    }
                }));
            }
            if let Some(dest_id) = added_mailboxes
                .into_iter()
                .find(|id| *id != stored.meta.mailbox_id)
            {
                if let Ok(dest_mb) = store.get_mailbox_by_id(account, dest_id).await {
                    let _ = store
                        .move_messages(
                            account,
                            stored.meta.mailbox_id,
                            &[stored.meta.uid],
                            &dest_mb.name,
                        )
                        .await;
                }
            }

            updated.insert(id_str.clone(), Value::Null);
        }
    }

    if let Some(destroy_arr) = args.get("destroy").and_then(Value::as_array) {
        for id_val in destroy_arr {
            let Some(id_str) = id_val.as_str() else {
                continue;
            };
            let Ok(msg_id) = Uuid::parse_str(id_str) else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(stored) = store.get_message_by_id(account, msg_id).await else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let _ = store
                .update_flags(
                    account,
                    stored.meta.mailbox_id,
                    &[stored.meta.uid],
                    FlagUpdate {
                        operation: FlagOperation::Add,
                        flags: BTreeSet::from([Flag::Deleted]),
                    },
                )
                .await;
            let _ = store
                .expunge_uids(account, stored.meta.mailbox_id, &[stored.meta.uid])
                .await;
            destroyed.push(id_str.to_string());
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed
    })
}

/// One attachment referenced by an `Email/set` create spec, before its bytes
/// are fetched from the blob store.
#[derive(Debug, Clone)]
struct AttachmentRef {
    blob_id: String,
    name: Option<String>,
    content_type: Option<String>,
    disposition: Option<String>,
    cid: Option<String>,
}

/// An attachment with its bytes resolved, ready to embed in the MIME message.
#[derive(Debug)]
struct OutgoingAttachment {
    name: String,
    content_type: String,
    disposition: String,
    cid: Option<String>,
    data: Bytes,
}

/// Builds a complete RFC 5322 / MIME message from an `Email/set` create spec.
///
/// Honours all `from`/`to`/`cc`/`replyTo` addresses (with display names),
/// a non-ASCII subject (RFC 2047), `inReplyTo`/`references`, `sentAt`,
/// text and HTML bodies, and attachments referenced either through the
/// `attachments` array or through `bodyStructure` sub-parts carrying a
/// `blobId`. Attachment bytes come from the upload blob store, or — for a
/// `"{message_id}:att-N"` blobId, as handed out by `Email/get` — from that
/// message in the same account, so forwarding keeps its attachments.
///
/// `bcc` is deliberately not written as a header: the stored raw message is
/// what `EmailSubmission/set` hands to the transport, and a `Bcc:` header
/// would leak blind recipients. Envelope recipients carry them instead.
///
/// On error returns the JMAP `SetError` object for `notCreated`; nothing is
/// stored in that case (no partial message).
async fn build_raw_email<S: MailStore>(
    store: &S,
    blobs: &MemoryBlobStore,
    account: &str,
    spec: &Value,
) -> Result<Bytes, Value> {
    // Resolve attachment bytes first: a missing/oversized blob must abort
    // the create before anything is stored.
    let mut attachments: Vec<OutgoingAttachment> = Vec::new();
    let mut total_attachment_bytes: usize = 0;
    for att_ref in collect_attachment_refs(spec) {
        let Some((data, _)) = resolve_blob_bytes(store, blobs, account, &att_ref.blob_id).await
        else {
            return Err(json!({
                "type": "blobNotFound",
                "description": format!("attachment blob not found: {}", att_ref.blob_id)
            }));
        };
        total_attachment_bytes = total_attachment_bytes.saturating_add(data.len());
        if total_attachment_bytes > MAX_ATTACHMENT_TOTAL_BYTES {
            return Err(json!({
                "type": "invalidProperties",
                "description": format!(
                    "attachments too large: combined size exceeds the maximum of {} bytes (25 MiB)",
                    MAX_ATTACHMENT_TOTAL_BYTES
                )
            }));
        }
        let disposition = match att_ref.disposition.as_deref() {
            Some(d) if d.eq_ignore_ascii_case("inline") => "inline".to_string(),
            _ => "attachment".to_string(),
        };
        attachments.push(OutgoingAttachment {
            name: sanitize_filename(att_ref.name.as_deref().unwrap_or("attachment")),
            content_type: sanitize_content_type(att_ref.content_type.as_deref()),
            disposition,
            cid: att_ref.cid.as_deref().and_then(normalize_msg_id),
            data,
        });
    }

    let from = parse_addresses(spec, "from");
    let from = if from.is_empty() {
        vec![(None, account.to_string())]
    } else {
        from
    };
    let to = parse_addresses(spec, "to");
    let to = if to.is_empty() {
        vec![(None, account.to_string())]
    } else {
        to
    };
    let cc = parse_addresses(spec, "cc");
    let reply_to = parse_addresses(spec, "replyTo");

    let subject = spec
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or("(no subject)");
    let date = spec
        .get("sentAt")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map_or_else(|| Utc::now().to_rfc2822(), |dt| dt.to_rfc2822());
    let message_id = msg_id_list(spec, "messageId")
        .into_iter()
        .next()
        .unwrap_or_else(|| {
            let domain = from
                .first()
                .and_then(|(_, email)| email.split_once('@').map(|(_, d)| d.to_string()))
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| "dovecrate.local".to_string());
            format!("<{}@{}>", Uuid::new_v4(), domain)
        });
    let in_reply_to = msg_id_list(spec, "inReplyTo");
    let mut references = msg_id_list(spec, "references");
    if references.is_empty() {
        references.clone_from(&in_reply_to);
    }

    let (text_body, html_body) = extract_bodies(spec);

    let mut raw = String::new();
    raw.push_str(&format!("From: {}\r\n", format_address_list(&from)));
    raw.push_str(&format!("To: {}\r\n", format_address_list(&to)));
    if !cc.is_empty() {
        raw.push_str(&format!("Cc: {}\r\n", format_address_list(&cc)));
    }
    if !reply_to.is_empty() {
        raw.push_str(&format!("Reply-To: {}\r\n", format_address_list(&reply_to)));
    }
    raw.push_str(&format!("Subject: {}\r\n", encode_header_text(subject)));
    raw.push_str(&format!("Date: {date}\r\n"));
    raw.push_str(&format!("Message-ID: {message_id}\r\n"));
    if let Some(first) = in_reply_to.first() {
        raw.push_str(&format!("In-Reply-To: {first}\r\n"));
    }
    if !references.is_empty() {
        raw.push_str(&format!("References: {}\r\n", references.join(" ")));
    }
    raw.push_str("MIME-Version: 1.0\r\n");

    // The body entity: a text part, or multipart/alternative when HTML is
    // present alongside (or instead of) the text body.
    let body_entity = match &html_body {
        Some(html) => {
            let alt_boundary = format!("=_dovecrate_alt_{}", Uuid::new_v4().simple());
            format!(
                "Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n\
                 --{alt_boundary}\r\n{}\r\n\
                 --{alt_boundary}\r\n{}\r\n\
                 --{alt_boundary}--",
                text_part("text/plain", &text_body),
                text_part("text/html", html)
            )
        }
        None => text_part("text/plain", &text_body),
    };

    if attachments.is_empty() {
        raw.push_str(&body_entity);
        raw.push_str("\r\n");
    } else {
        let boundary = loop {
            let candidate = format!("=_dovecrate_{}", Uuid::new_v4().simple());
            if !text_body.contains(&candidate)
                && html_body.as_deref().is_none_or(|h| !h.contains(&candidate))
            {
                break candidate;
            }
        };
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        ));
        raw.push_str(&format!("--{boundary}\r\n{body_entity}\r\n"));
        for att in &attachments {
            raw.push_str(&format!("--{boundary}\r\n"));
            raw.push_str(&format!(
                "Content-Type: {}; {}\r\n",
                att.content_type,
                filename_params("name", &att.name)
            ));
            raw.push_str(&format!(
                "Content-Disposition: {}; {}\r\n",
                att.disposition,
                filename_params("filename", &att.name)
            ));
            if let Some(cid) = &att.cid {
                raw.push_str(&format!("Content-ID: {cid}\r\n"));
            }
            raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            raw.push_str(&base64_wrap(&att.data));
            raw.push_str("\r\n");
        }
        raw.push_str(&format!("--{boundary}--\r\n"));
    }

    Ok(Bytes::from(raw))
}

/// Collects attachment references from `spec.attachments[]` and from
/// `spec.bodyStructure` sub-parts carrying a `blobId` (the text/HTML body
/// parts are skipped). The same blob listed in both places is kept once.
fn collect_attachment_refs(spec: &Value) -> Vec<AttachmentRef> {
    fn walk_body_structure(part: &Value, out: &mut Vec<AttachmentRef>) {
        let part_type = part
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let disposition = part.get("disposition").and_then(Value::as_str);
        let is_body_text = matches!(part_type.as_str(), "text/plain" | "text/html")
            && !disposition.is_some_and(|d| d.eq_ignore_ascii_case("attachment"));
        if !is_body_text {
            if let Some(blob_id) = part.get("blobId").and_then(Value::as_str) {
                out.push(AttachmentRef {
                    blob_id: blob_id.to_string(),
                    name: part
                        .get("name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    content_type: part
                        .get("type")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    disposition: disposition.map(ToString::to_string),
                    cid: part
                        .get("cid")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                });
            }
        }
        if let Some(sub_parts) = part.get("subParts").and_then(Value::as_array) {
            for sub in sub_parts {
                walk_body_structure(sub, out);
            }
        }
    }

    let mut refs: Vec<AttachmentRef> = Vec::new();
    if let Some(structure) = spec.get("bodyStructure") {
        walk_body_structure(structure, &mut refs);
    }
    if let Some(list) = spec.get("attachments").and_then(Value::as_array) {
        for att in list {
            let Some(blob_id) = att.get("blobId").and_then(Value::as_str) else {
                continue;
            };
            let name = att.get("name").and_then(Value::as_str);
            // Skip duplicates of a bodyStructure part (same blob, and the
            // name is absent or identical); the same file attached twice
            // under different names is kept twice.
            let duplicate = refs.iter().any(|r| {
                r.blob_id == blob_id
                    && (name.is_none() || r.name.is_none() || r.name.as_deref() == name)
            });
            if duplicate {
                continue;
            }
            refs.push(AttachmentRef {
                blob_id: blob_id.to_string(),
                name: name.map(ToString::to_string),
                content_type: att
                    .get("type")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                disposition: att
                    .get("disposition")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                cid: att
                    .get("cid")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            });
        }
    }
    refs
}

/// Picks the text and HTML bodies out of `bodyValues`, using `bodyStructure`
/// part types when present and the conventional `text`/`html` partIds
/// otherwise. Falls back to the first body value as plain text (the previous
/// behaviour for specs without a body structure).
fn extract_bodies(spec: &Value) -> (String, Option<String>) {
    fn walk(part: &Value, out: &mut Vec<(String, String)>) {
        if let (Some(part_id), Some(part_type)) = (
            part.get("partId").and_then(Value::as_str),
            part.get("type").and_then(Value::as_str),
        ) {
            out.push((part_id.to_string(), part_type.to_ascii_lowercase()));
        }
        if let Some(sub_parts) = part.get("subParts").and_then(Value::as_array) {
            for sub in sub_parts {
                walk(sub, out);
            }
        }
    }
    let values: Vec<(String, String)> = spec
        .get("bodyValues")
        .and_then(Value::as_object)
        .map(|bv| {
            bv.iter()
                .filter_map(|(part_id, v)| {
                    v.get("value")
                        .and_then(Value::as_str)
                        .map(|value| (part_id.clone(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let by_part_id = |part_id: &str| {
        values
            .iter()
            .find(|(id, _)| id == part_id)
            .map(|(_, v)| v.clone())
    };

    let mut typed_part_ids: Vec<(String, String)> = Vec::new();
    if let Some(structure) = spec.get("bodyStructure") {
        walk(structure, &mut typed_part_ids);
    }
    let by_type = |wanted: &str| {
        typed_part_ids
            .iter()
            .find(|(_, t)| t == wanted)
            .and_then(|(part_id, _)| by_part_id(part_id))
    };

    let html = by_type("text/html").or_else(|| by_part_id("html"));
    let text = by_type("text/plain")
        .or_else(|| by_part_id("text"))
        .or_else(|| {
            if html.is_none() {
                values.first().map(|(_, v)| v.clone())
            } else {
                None
            }
        });
    match (text, html) {
        (Some(text), html) => (text, html),
        (None, Some(html)) => (crate::store::strip_html_tags(&html), Some(html)),
        (None, None) => (String::new(), None),
    }
}

/// Resolves a blobId to bytes (and a content type when known): first the
/// upload blob store, then a `"{message_id}:att-N"` attachment reference into
/// a message owned by `account`, then a bare message id (whole raw message).
async fn resolve_blob_bytes<S: MailStore>(
    store: &S,
    blobs: &MemoryBlobStore,
    account: &str,
    blob_id: &str,
) -> Option<(Bytes, Option<String>)> {
    if let Ok(data) = blobs.get(blob_id).await {
        return Some((data, None));
    }
    if blob_id.contains(':') {
        return extract_message_attachment(store, account, blob_id)
            .await
            .map(|(bytes, content_type)| (bytes, Some(content_type)));
    }
    if let Ok(uuid) = Uuid::parse_str(blob_id) {
        if let Ok(msg) = store.get_message_by_id(account, uuid).await {
            return Some((msg.body, Some("message/rfc822".to_string())));
        }
    }
    None
}

/// Extracts the Nth attachment (`att-N`, 1-based, matching the partIds
/// `format_jmap_email` hands out) from a stored message of `account`.
/// Returns the decoded bytes and the part's content type.
async fn extract_message_attachment<S: MailStore>(
    store: &S,
    account: &str,
    blob_id: &str,
) -> Option<(Bytes, String)> {
    use mail_parser::MimeHeaders as _;

    let (message_id, part_id) = blob_id.split_once(':')?;
    let index: usize = part_id.strip_prefix("att-")?.parse().ok()?;
    if index == 0 {
        return None;
    }
    let uuid = Uuid::parse_str(message_id).ok()?;
    let stored = store.get_message_by_id(account, uuid).await.ok()?;
    let parsed = mail_parser::MessageParser::default().parse(&*stored.body)?;
    let part = parsed.attachments().nth(index - 1)?;
    let content_type = part.content_type().map_or_else(
        || "application/octet-stream".to_string(),
        |ct| match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub),
            None => ct.ctype().to_string(),
        },
    );
    Some((
        Bytes::copy_from_slice(part.contents()),
        sanitize_content_type(Some(&content_type)),
    ))
}

/// Parses a JMAP address array (`[{name, email}, ...]`), dropping entries
/// whose email is empty or contains whitespace / header-breaking characters.
fn parse_addresses(spec: &Value, key: &str) -> Vec<(Option<String>, String)> {
    spec.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let email = v.get("email").and_then(Value::as_str)?.trim();
                    if email.is_empty()
                        || email
                            .chars()
                            .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | ','))
                    {
                        return None;
                    }
                    let name = v
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|n| !n.is_empty())
                        .map(ToString::to_string);
                    Some((name, email.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn format_address_list(addresses: &[(Option<String>, String)]) -> String {
    let formatted: Vec<String> = addresses
        .iter()
        .map(|(name, email)| match name {
            Some(name) if name.is_ascii() && !name.chars().any(|c| matches!(c, '"' | '\\')) => {
                // Quote display names containing specials; leave plain
                // names bare.
                if name.chars().any(|c| {
                    matches!(
                        c,
                        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | ',' | '.'
                    )
                }) {
                    format!("\"{name}\" <{email}>")
                } else {
                    format!("{name} <{email}>")
                }
            }
            Some(name) if name.is_ascii() => {
                let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\" <{email}>")
            }
            Some(name) => format!("{} <{email}>", encode_header_text(name)),
            None => email.clone(),
        })
        .collect();
    // Fold long address lists at commas (CRLF + WSP).
    let mut out = String::new();
    let mut line_len = 0usize;
    for (i, addr) in formatted.iter().enumerate() {
        if i > 0 {
            if line_len + 2 + addr.len() > 76 {
                out.push_str(",\r\n ");
                line_len = 1;
            } else {
                out.push_str(", ");
                line_len += 2;
            }
        }
        out.push_str(addr);
        line_len += addr.len();
    }
    out
}

/// Strips CR/LF (header injection) and encodes non-ASCII text as RFC 2047
/// UTF-8 encoded-words, chunked so each word stays within 75 characters.
fn encode_header_text(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.is_ascii() {
        return clean.to_string();
    }
    let mut words: Vec<String> = Vec::new();
    let mut chunk = String::new();
    for ch in clean.chars() {
        // 45 bytes -> 60 base64 chars + 12 wrapper chars = 72 <= 75.
        if chunk.len() + ch.len_utf8() > 45 && !chunk.is_empty() {
            words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
            chunk = String::new();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

/// Normalizes a message-id-ish value to `<...>` form, or `None` if it
/// contains characters that cannot appear in a header.
fn normalize_msg_id(raw: &str) -> Option<String> {
    let inner = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    if inner.is_empty()
        || inner
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"'))
    {
        return None;
    }
    Some(format!("<{inner}>"))
}

/// Reads a JMAP message-id property, which may be a string or an array of
/// strings (ids without angle brackets per RFC 8621).
fn msg_id_list(spec: &Value, key: &str) -> Vec<String> {
    match spec.get(key) {
        Some(Value::String(s)) => normalize_msg_id(s).into_iter().collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .filter_map(normalize_msg_id)
            .collect(),
        _ => Vec::new(),
    }
}

/// Validates a `type/subtype` content type, falling back to
/// `application/octet-stream` for anything malformed or header-unsafe.
fn sanitize_content_type(raw: Option<&str>) -> String {
    let fallback = "application/octet-stream".to_string();
    let Some(raw) = raw else { return fallback };
    let main = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let Some((top, sub)) = main.split_once('/') else {
        return fallback;
    };
    let valid_token = |t: &str| {
        !t.is_empty()
            && t.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '!' | '#' | '$' | '&' | '-' | '^' | '_' | '.' | '+')
            })
    };
    if valid_token(top) && valid_token(sub) {
        main
    } else {
        fallback
    }
}

/// Makes a filename safe for a quoted header parameter / download
/// disposition: drops any directory part and control characters.
fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "attachment".to_string()
    } else {
        cleaned
    }
}

/// Renders `param="ascii"` plus, for non-ASCII names, an RFC 2231
/// `param*=UTF-8''percent-encoded` carrying the exact filename.
fn filename_params(param: &str, filename: &str) -> String {
    let ascii_fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_control() {
                c
            } else {
                '_'
            }
        })
        .collect();
    let quoted = ascii_fallback.replace('\\', "\\\\").replace('"', "\\\"");
    if filename.is_ascii() {
        format!("{param}=\"{quoted}\"")
    } else {
        format!(
            "{param}=\"{quoted}\"; {param}*=UTF-8''{}",
            rfc2231_encode(filename)
        )
    }
}

/// RFC 2231 attr-char percent-encoding of a filename's UTF-8 bytes.
fn rfc2231_encode(value: &str) -> String {
    let mut out = String::new();
    for &b in value.as_bytes() {
        let attr_char = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if attr_char {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Base64-encodes data wrapped at 76 columns with CRLF (RFC 2045).
fn base64_wrap(data: &[u8]) -> String {
    let encoded = BASE64.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2);
    let mut rest = encoded.as_str();
    while rest.len() > 76 {
        let (line, tail) = rest.split_at(76);
        out.push_str(line);
        out.push_str("\r\n");
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// Renders one `text/plain` / `text/html` MIME entity (headers + body, no
/// trailing CRLF). ASCII bodies stay readable 7bit; anything else (or very
/// long lines) is base64 so the stored message is always transfer-safe.
fn text_part(content_type: &str, body: &str) -> String {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let seven_bit_safe = normalized.is_ascii()
        && normalized
            .lines()
            .all(|line| line.len() <= 900 && !line.ends_with([' ', '\t']));
    if seven_bit_safe {
        let crlf = normalized.replace('\n', "\r\n");
        let crlf = crlf.trim_end_matches("\r\n");
        format!(
            "Content-Type: {content_type}; charset=utf-8\r\n\
             Content-Transfer-Encoding: 7bit\r\n\r\n{crlf}"
        )
    } else {
        format!(
            "Content-Type: {content_type}; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            base64_wrap(normalized.as_bytes())
        )
    }
}

async fn handle_email_changes<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let since_str = args
        .get("sinceState")
        .and_then(Value::as_str)
        .unwrap_or("0");
    let since_num = since_str.parse::<u64>().unwrap_or(0);
    let new_state = compute_account_state(store, account).await.to_string();

    let mut updated = Vec::new();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    for mb in mailboxes {
        let msgs = store
            .list_messages_since_modseq(account, mb.id, since_num)
            .await
            .unwrap_or_default();
        for m in msgs {
            updated.push(m.id.to_string());
        }
    }

    json!({
        "accountId": account,
        "oldState": since_str,
        "newState": new_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": updated,
        "destroyed": []
    })
}

async fn handle_thread_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mut threads: HashMap<String, Vec<String>> = HashMap::new();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    for mb in mailboxes {
        let msgs = store
            .list_messages(account, mb.id)
            .await
            .unwrap_or_default();
        for m in msgs {
            let tid = compute_thread_id(&m);
            threads.entry(tid).or_default().push(m.id.to_string());
        }
    }

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    if let Some(wanted) = filter_ids {
        for tid in wanted {
            if let Some(email_ids) = threads.get(&tid) {
                list.push(json!({ "id": tid, "emailIds": email_ids }));
            } else {
                not_found.push(tid);
            }
        }
    } else {
        for (tid, email_ids) in threads {
            list.push(json!({ "id": tid, "emailIds": email_ids }));
        }
    }

    let state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

async fn handle_email_submission_set<S: MailStore>(
    store: &S,
    transport: Option<&dyn SubmissionTransport>,
    blobs: &MemoryBlobStore,
    account: &str,
    args: &Value,
) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut not_created = Map::new();
    // Creation id -> email id, for resolving "#<creation id>" keys in
    // onSuccessUpdateEmail / onSuccessDestroyEmail (RFC 8621 §7.5).
    let mut created_email_ids: HashMap<String, String> = HashMap::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let Some(email_id_str) = spec.get("emailId").and_then(Value::as_str) else {
                not_created.insert(
                    client_id.clone(),
                    json!({"type": "invalidProperties", "description": "missing emailId"}),
                );
                continue;
            };
            let Ok(email_id) = Uuid::parse_str(email_id_str) else {
                not_created.insert(client_id.clone(), json!({"type": "invalidEmail"}));
                continue;
            };
            let Ok(stored) = store.get_message_by_id(account, email_id).await else {
                not_created.insert(client_id.clone(), json!({"type": "invalidEmail"}));
                continue;
            };

            let mail_from = spec
                .pointer("/envelope/mailFrom/email")
                .and_then(Value::as_str)
                .map_or_else(|| account.to_string(), ToString::to_string);
            let mut rcpt_to: Vec<String> = spec
                .pointer("/envelope/rcptTo")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| {
                            v.get("email")
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rcpt_to.is_empty() {
                rcpt_to.clone_from(&stored.meta.headers.to);
            }

            // Never fake success: without a transport nothing would
            // be delivered, and the client would believe mail sent
            // that silently vanished.
            let Some(tx) = transport else {
                warn!(%account, %email_id, "JMAP EmailSubmission rejected: no outbound SMTP relay configured");
                not_created.insert(
                    client_id.clone(),
                    json!({
                        "type": "cannotSend",
                        "description": "no outbound SMTP relay configured \
                            (set DOVECRATE_OUTBOUND_SMTP_ADDR or [outbound] smtp_addr); \
                            message was not sent"
                    }),
                );
                continue;
            };
            let submission_id = match tx
                .send(SubmissionRequest {
                    account: account.to_string(),
                    email_id,
                    from: mail_from,
                    rcpt_to,
                    raw_message: stored.body.clone(),
                })
                .await
            {
                Ok(queue_id) => queue_id,
                Err(err) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "cannotSend", "description": err}),
                    );
                    continue;
                }
            };

            info!(%account, %email_id, %submission_id, "JMAP EmailSubmission dispatched");
            created_email_ids.insert(client_id.clone(), email_id.to_string());
            created.insert(
                client_id.clone(),
                json!({
                    "id": submission_id,
                    "sendAt": Utc::now().to_rfc3339(),
                    "undoStatus": "final"
                }),
            );
        }
    }

    // Apply optional onSuccessUpdateEmail / onSuccessDestroyEmail hooks.
    // A "#<creation id>" key/entry refers to the email submitted by
    // that creation in this call; it applies only if that creation
    // succeeded. Plain email ids pass through unchanged.
    let resolve_hook_id = |key: &str| -> Option<String> {
        match key.strip_prefix('#') {
            Some(client_id) => created_email_ids.get(client_id).cloned(),
            None => Some(key.to_string()),
        }
    };
    if let Some(on_update) = args.get("onSuccessUpdateEmail").and_then(Value::as_object) {
        let mut update_map = Map::new();
        for (k, v) in on_update {
            if let Some(email_id) = resolve_hook_id(k) {
                update_map.insert(email_id, v.clone());
            }
        }
        if !update_map.is_empty() {
            let _ =
                handle_email_set(store, None, blobs, account, &json!({"update": update_map})).await;
        }
    }
    if let Some(on_destroy) = args.get("onSuccessDestroyEmail").and_then(Value::as_array) {
        let destroy_ids: Vec<Value> = on_destroy
            .iter()
            .filter_map(Value::as_str)
            .filter_map(resolve_hook_id)
            .map(Value::String)
            .collect();
        if !destroy_ids.is_empty() {
            let _ = handle_email_set(
                store,
                None,
                blobs,
                account,
                &json!({"destroy": destroy_ids}),
            )
            .await;
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "notCreated": not_created
    })
}

fn format_jmap_email(meta: &MessageMeta, raw: &[u8]) -> Value {
    let parsed = ParsedMime::parse(raw);
    let mut keywords = BTreeMap::new();
    for flag in &meta.flags {
        keywords.insert(flag.as_jmap_keyword().to_string(), true);
    }
    let mut mailbox_ids = BTreeMap::new();
    mailbox_ids.insert(meta.mailbox_id.to_string(), true);

    let mut body_values = Map::new();
    let mut text_body = Vec::new();
    let mut html_body = Vec::new();
    if let Some(ref txt) = parsed.text_body {
        body_values.insert(
            "text".into(),
            json!({"value": txt, "isEncodingProblem": false, "isTruncated": false}),
        );
        text_body.push(json!({"partId": "text", "type": "text/plain"}));
    }
    if let Some(ref html) = parsed.html_body {
        body_values.insert(
            "html".into(),
            json!({"value": html, "isEncodingProblem": false, "isTruncated": false}),
        );
        html_body.push(json!({"partId": "html", "type": "text/html"}));
    }

    let attachments: Vec<Value> = parsed
        .attachments
        .iter()
        .map(|a| {
            json!({
                "partId": a.part_id,
                "blobId": format!("{}:{}", meta.id, a.part_id),
                "name": a.filename,
                "type": a.content_type,
                "size": a.size_bytes,
                "cid": a.content_id,
                "disposition": a.disposition
            })
        })
        .collect();

    json!({
        "id": meta.id.to_string(),
        "blobId": meta.blob_id,
        "threadId": compute_thread_id(meta),
        "mailboxIds": mailbox_ids,
        "keywords": keywords,
        "size": meta.size,
        "receivedAt": meta.internal_date.to_rfc3339(),
        "messageId": parsed.message_id.as_ref().map(|m| vec![m]),
        "inReplyTo": parsed.in_reply_to.as_ref().map(|m| vec![m]),
        "subject": parsed.subject,
        "from": parsed.from.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "to": parsed.to.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "cc": parsed.cc.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "preview": parsed.preview(),
        "hasAttachment": !attachments.is_empty(),
        "textBody": text_body,
        "htmlBody": html_body,
        "attachments": attachments,
        "bodyValues": body_values
    })
}

fn compute_thread_id(meta: &MessageMeta) -> String {
    let base = meta
        .headers
        .in_reply_to
        .as_deref()
        .or(meta.headers.message_id.as_deref())
        .unwrap_or(&meta.headers.subject);
    let normalized = base
        .trim()
        .trim_start_matches("Re:")
        .trim_start_matches("RE:")
        .trim_start_matches("Fwd:")
        .trim()
        .to_ascii_lowercase();
    format!("T-{:x}", fnv1a_64(normalized.as_bytes()))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn jmap_keyword_to_flag(kw: &str) -> Flag {
    match kw {
        "$seen" => Flag::Seen,
        "$answered" => Flag::Answered,
        "$flagged" => Flag::Flagged,
        "$deleted" => Flag::Deleted,
        "$draft" => Flag::Draft,
        "$recent" => Flag::Recent,
        other => Flag::Custom(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use crate::fts::FtsIndex;
    use crate::store::{AppendRequest, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use axum::body::Body;
    use axum::http::Request;
    use bytes::Bytes;
    use tower::ServiceExt;

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingTransport {
        sent: std::sync::Mutex<Vec<SubmissionRequest>>,
    }

    #[async_trait]
    impl SubmissionTransport for RecordingTransport {
        async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
            let id = format!("queued-{}", req.email_id);
            self.sent.lock().unwrap().push(req);
            Ok(id)
        }
    }

    #[tokio::test]
    async fn jmap_discovery_mailbox_email_backref_thread_and_submission() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let raw = Bytes::from_static(
            b"From: Bob <bob@example.com>\r\nTo: Alice <alice@example.com>\r\nSubject: JMAP Test\r\nMessage-ID: <m1@example.com>\r\n\r\nSearching with Tantivy over JMAP works!",
        );
        let meta = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: raw.clone(),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();
        fts.index_raw_message("alice@example.com", meta.mailbox_id, meta.uid, &raw)
            .unwrap();

        let transport = Arc::new(RecordingTransport::default());
        let app = router(
            JmapState::new(
                Arc::clone(&store),
                Some(Arc::clone(&fts)),
                "https://mail.example.com",
            )
            .with_submission_transport(transport.clone()),
        );

        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        // 1. Discovery /.well-known/jmap
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let session: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(session["apiUrl"], "https://mail.example.com/jmap");

        // 2. Batch POST /jmap: Mailbox/get + Email/query + back-referenced Email/get (#ids) + Thread/get + Email/set + EmailSubmission/set
        let jmap_req = json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [
                ["Mailbox/get", {"accountId": "alice@example.com"}, "c0"],
                ["Email/query", {"accountId": "alice@example.com", "filter": {"text": "Tantivy"}}, "c1"],
                ["Email/get", {
                    "accountId": "alice@example.com",
                    "#ids": {"resultOf": "c1", "name": "Email/query", "path": "/ids"}
                }, "c2"],
                ["Thread/get", {"accountId": "alice@example.com"}, "c3"],
                ["Email/set", {
                    "accountId": "alice@example.com",
                    "update": {
                        meta.id.to_string(): {"keywords/$seen": true}
                    }
                }, "c4"],
                ["EmailSubmission/set", {
                    "accountId": "alice@example.com",
                    "create": {
                        "sub1": {"emailId": meta.id.to_string()}
                    }
                }, "c5"]
            ]
        });

        let resp2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(jmap_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let jmap_resp: Value = serde_json::from_slice(&body2).unwrap();
        let calls = jmap_resp["methodResponses"].as_array().unwrap();
        assert_eq!(calls.len(), 6);
        // Mailbox/get
        assert_ne!(calls[0][1]["list"].as_array().unwrap().len(), 0);
        // Email/query
        assert_eq!(calls[1][1]["ids"][0], meta.id.to_string());
        // Email/get resolved via #ids back-reference!
        assert_eq!(calls[2][1]["list"][0]["subject"], "JMAP Test");
        assert!(calls[2][1]["list"][0]["preview"]
            .as_str()
            .unwrap()
            .contains("Tantivy"));
        // Thread/get
        assert_eq!(calls[3][1]["list"].as_array().unwrap().len(), 1);
        // Email/set marked $seen
        assert!(calls[4][1]["updated"].get(meta.id.to_string()).is_some());
        // EmailSubmission/set accepted and actually handed to the transport
        assert!(calls[5][1]["created"].get("sub1").is_some());
        assert_eq!(transport.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn jmap_mailbox_set_changes_and_email_create_destroy() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let app = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ));
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        // Create mailbox + create email + query changes
        let req1 = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Mailbox/set", {
                    "accountId": "alice@example.com",
                    "create": { "mb1": { "name": "Projects" } }
                }, "m1"],
                ["Email/set", {
                    "accountId": "alice@example.com",
                    "create": {
                        "e1": {
                            "subject": "Draft Plan",
                            "from": [{"email": "alice@example.com"}],
                            "to": [{"email": "bob@example.com"}],
                            "keywords": {"$draft": true},
                            "bodyValues": {"t": {"value": "Initial plan body"}}
                        }
                    }
                }, "e1"],
                ["Mailbox/changes", {"accountId": "alice@example.com", "sinceState": "0"}, "mc1"],
                ["Email/changes", {"accountId": "alice@example.com", "sinceState": "0"}, "ec1"]
            ]
        });

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req1.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        let calls = parsed["methodResponses"].as_array().unwrap();

        let created_mb_id = calls[0][1]["created"]["mb1"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let created_email_id = calls[1][1]["created"]["e1"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(calls[2][1]["updated"].as_array().unwrap().len(), 0);
        assert!(calls[3][1]["updated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(created_email_id.as_str())));

        // Destroy both email and mailbox
        let req2 = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Email/set", {"accountId": "alice@example.com", "destroy": [created_email_id]}, "d1"],
                ["Mailbox/set", {"accountId": "alice@example.com", "destroy": [created_mb_id]}, "d2"]
            ]
        });
        let resp2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req2.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes2 = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed2: Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(
            parsed2["methodResponses"][0][1]["destroyed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parsed2["methodResponses"][1][1]["destroyed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Regression: creating INBOX again (account creation already made
        // it) must report alreadyExists, not invalidArguments, so mailox
        // provisioning is idempotent instead of 502.
        let req3 = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Mailbox/set", {
                    "accountId": "alice@example.com",
                    "create": { "inbox": { "name": "INBOX", "role": "inbox" } }
                }, "m3"]
            ]
        });
        let resp3 = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(req3.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(resp3.status(), StatusCode::OK);
        let bytes3 = axum::body::to_bytes(resp3.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed3: Value = serde_json::from_slice(&bytes3).unwrap();
        assert_eq!(
            parsed3["methodResponses"][0][1]["notCreated"]["inbox"]["type"],
            "alreadyExists"
        );
    }
}

async fn upload_blob<S: MailStore>(
    State(state): State<JmapState<S>>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(account) = authenticate(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };
    if !account.eq_ignore_ascii_case(&account_id) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Account mismatch"})),
        )
            .into_response();
    }
    // The route's DefaultBodyLimit already rejects bodies over the cap with
    // 413 before they are buffered; keep the explicit check as a backstop.
    if body.len() > MAX_UPLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "detail": format!(
                    "Upload too large: maximum size is {MAX_UPLOAD_BYTES} bytes (25 MiB)"
                )
            })),
        )
            .into_response();
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let size = body.len();
    match state.blobs.put(body).await {
        Ok(blob_id) => (
            StatusCode::CREATED,
            Json(json!({
                "accountId": account,
                "blobId": blob_id,
                "type": content_type,
                "size": size
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"detail": e.to_string()})),
        )
            .into_response(),
    }
}

async fn download_blob<S: MailStore>(
    State(state): State<JmapState<S>>,
    Path((account_id, blob_id, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(account) = authenticate(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };
    if !account.eq_ignore_ascii_case(&account_id) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Account mismatch"})),
        )
            .into_response();
    }
    // A "{message_id}:att-N" blobId (as handed out in Email/get
    // attachments) downloads that attachment part with its own content
    // type; uploaded blobs and whole messages keep working as before.
    let resolved = if blob_id.contains(':') {
        extract_message_attachment(&*state.store, &account, &blob_id).await
    } else {
        // Uploaded blobs / whole messages: content type as before.
        resolve_blob_bytes(&*state.store, &state.blobs, &account, &blob_id)
            .await
            .map(|(bytes, _)| (bytes, "application/octet-stream".to_string()))
    };
    let Some((bytes, content_type)) = resolved else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"detail": "Blob not found"})),
        )
            .into_response();
    };

    let disp = format!(
        "attachment; {}",
        filename_params("filename", &sanitize_filename(&name))
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disp),
        ],
        bytes,
    )
        .into_response()
}

/// RFC 8620 section 7.3 `EventSource` Push endpoint streaming live `StateChange` SSE events.
async fn event_source<S: MailStore + 'static>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Subscribe before authenticating (Argon2 verify takes tens of ms):
    // events published during auth must not be lost.
    let rx = state.store.subscribe();
    let Some(account) = authenticate(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };

    let account_filter = account.clone();
    let stream = BroadcastStream::new(rx).filter_map(move |ev| {
        let Ok(store_ev) = ev else {
            return None;
        };
        let (ev_account, changed_types, modseq) = match store_ev {
            StoreEvent::MessageAppended {
                account, modseq, ..
            } => (
                account,
                json!({"Email": modseq.to_string(), "Mailbox": modseq.to_string()}),
                modseq,
            ),
            StoreEvent::FlagsChanged {
                account,
                highest_modseq,
                ..
            } => (
                account,
                json!({"Email": highest_modseq.to_string()}),
                highest_modseq,
            ),
            StoreEvent::MessagesExpunged {
                account,
                highest_modseq,
                ..
            } => (
                account,
                json!({"Email": highest_modseq.to_string(), "Mailbox": highest_modseq.to_string()}),
                highest_modseq,
            ),
            StoreEvent::MailboxChanged { account, .. } => (account, json!({"Mailbox": "1"}), 1u64),
        };
        if !ev_account.eq_ignore_ascii_case(&account_filter) {
            return None;
        }
        let payload = json!({
            "@type": "StateChange",
            "changed": {
                account_filter.clone(): changed_types
            }
        });
        let event = Event::default()
            .event("state")
            .id(modseq.to_string())
            .data(payload.to_string());
        Some(Ok::<Event, Infallible>(event))
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn handle_identity_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let state = compute_account_state(store, account).await.to_string();
    let display_name = account.split('@').next().unwrap_or(account);
    let identity = json!({
        "id": format!("id-{account}"),
        "name": display_name,
        "email": account,
        "replyTo": null,
        "bcc": null,
        "textSignature": "",
        "htmlSignature": "",
        "mayDelete": false
    });
    let list = if let Some(ids) = args.get("ids").and_then(Value::as_array) {
        let wanted: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
        if wanted.contains(&format!("id-{account}").as_str()) {
            vec![identity]
        } else {
            Vec::new()
        }
    } else {
        vec![identity]
    };
    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": []
    })
}

async fn handle_email_query_changes<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    account: &str,
    args: &Value,
) -> Value {
    let since_state = args
        .get("sinceQueryState")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let query_res = handle_email_query(store, fts, account, args).await;
    let new_state = query_res
        .get("queryState")
        .and_then(Value::as_str)
        .unwrap_or("1")
        .to_string();
    let all_ids: Vec<String> = query_res
        .get("ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut added = Vec::new();
    for (idx, id_str) in all_ids.iter().enumerate() {
        if let Ok(uuid) = Uuid::parse_str(id_str) {
            if let Ok(msg) = store.get_message_by_id(account, uuid).await {
                if msg.meta.modseq > since_state {
                    added.push(json!({ "id": id_str, "index": idx }));
                }
            }
        }
    }

    json!({
        "accountId": account,
        "oldQueryState": since_state.to_string(),
        "newQueryState": new_state,
        "total": all_ids.len(),
        "removed": [],
        "added": added
    })
}

async fn handle_email_import<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    blobs: &MemoryBlobStore,
    account: &str,
    args: &Value,
) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut not_created = Map::new();

    if let Some(emails) = args.get("emails").and_then(Value::as_object) {
        for (client_id, spec) in emails {
            let Some(blob_id) = spec.get("blobId").and_then(Value::as_str) else {
                not_created.insert(
                    client_id.clone(),
                    json!({"type": "invalidProperties", "description": "missing blobId"}),
                );
                continue;
            };
            let Ok(raw) = blobs.get(blob_id).await else {
                not_created.insert(client_id.clone(), json!({"type": "blobNotFound"}));
                continue;
            };

            let target_mb_name =
                if let Some(mb_ids) = spec.get("mailboxIds").and_then(Value::as_object) {
                    let mut found = None;
                    for (id_str, enabled) in mb_ids {
                        if enabled.as_bool().unwrap_or(false) {
                            if let Ok(uuid) = Uuid::parse_str(id_str) {
                                if let Ok(mb) = store.get_mailbox_by_id(account, uuid).await {
                                    found = Some(mb.name);
                                    break;
                                }
                            }
                        }
                    }
                    found.unwrap_or_else(|| "INBOX".to_string())
                } else {
                    "INBOX".to_string()
                };

            let mut flags = BTreeSet::new();
            if let Some(kw) = spec.get("keywords").and_then(Value::as_object) {
                for (k, v) in kw {
                    if v.as_bool().unwrap_or(false) {
                        flags.insert(match k.as_str() {
                            "$seen" => Flag::Seen,
                            "$answered" => Flag::Answered,
                            "$flagged" => Flag::Flagged,
                            "$deleted" => Flag::Deleted,
                            "$draft" => Flag::Draft,
                            other => Flag::Custom(other.to_string()),
                        });
                    }
                }
            }

            match store
                .append_message(AppendRequest {
                    account: account.to_string(),
                    mailbox: target_mb_name,
                    raw: raw.clone(),
                    flags,
                    internal_date: None,
                })
                .await
            {
                Ok(meta) => {
                    if let Some(index) = fts {
                        let _ = index.index_raw_message(account, meta.mailbox_id, meta.uid, &raw);
                    }
                    created.insert(
                        client_id.clone(),
                        json!({
                            "id": meta.id.to_string(),
                            "blobId": meta.id.to_string(),
                            "threadId": format!("T-{}", meta.id),
                            "size": meta.size
                        }),
                    );
                }
                Err(e) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "serverFail", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "notCreated": not_created
    })
}

#[cfg(test)]
mod phase3_jmap_tests {
    use std::sync::{Arc, Mutex};

    use crate::fts::FtsIndex;
    use crate::store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::Request;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use tower::ServiceExt;

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingTransport {
        sent: Mutex<Vec<SubmissionRequest>>,
    }

    #[async_trait]
    impl SubmissionTransport for RecordingTransport {
        async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
            let id = format!("queued-{}", req.email_id);
            if let Ok(mut g) = self.sent.lock() {
                g.push(req);
            }
            Ok(id)
        }
    }

    #[tokio::test]
    async fn jmap_upload_import_download_identity_querychanges_submission_and_sse_push() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        let inbox = store
            .get_mailbox("alice@example.com", "INBOX")
            .await
            .unwrap();

        let transport = Arc::new(RecordingTransport::default());
        let app = router(
            JmapState::new(store.clone(), Some(fts.clone()), "https://mail.example.com")
                .with_submission_transport(transport.clone()),
        );
        let auth = format!("Basic {}", BASE64.encode(b"alice@example.com:secret"));

        let raw_eml = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Imported via Blob\r\n\r\nHello JMAP!";
        let upload_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap/upload/alice@example.com/")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "message/rfc822")
                    .body(Body::from(raw_eml.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::CREATED);
        let upload_bytes = axum::body::to_bytes(upload_resp.into_body(), 65536)
            .await
            .unwrap();
        let upload_json: Value = serde_json::from_slice(&upload_bytes).unwrap();
        let blob_id = upload_json["blobId"].as_str().unwrap().to_string();

        let batch_req = json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [
                ["Identity/get", { "accountId": "alice@example.com" }, "c0"],
                ["Email/import", {
                    "accountId": "alice@example.com",
                    "emails": {
                        "imp1": {
                            "blobId": blob_id,
                            "mailboxIds": { inbox.id.to_string(): true },
                            "keywords": { "$seen": true }
                        }
                    }
                }, "c1"],
                ["Email/queryChanges", {
                    "accountId": "alice@example.com",
                    "sinceQueryState": "0"
                }, "c2"],
                ["EmailSubmission/set", {
                    "accountId": "alice@example.com",
                    "create": {
                        "sub1": {
                            "#emailId": {
                                "resultOf": "c1",
                                "name": "Email/import",
                                "path": "/created/imp1/id"
                            }
                        }
                    }
                }, "c3"]
            ]
        });

        let api_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(batch_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(api_resp.status(), StatusCode::OK);
        let api_bytes = axum::body::to_bytes(api_resp.into_body(), 65536)
            .await
            .unwrap();
        let api_json: Value = serde_json::from_slice(&api_bytes).unwrap();
        let resps = api_json["methodResponses"].as_array().unwrap();
        assert_eq!(resps[0][1]["list"][0]["email"], "alice@example.com");
        let imported_id = resps[1][1]["created"]["imp1"]["id"].as_str().unwrap();
        assert_eq!(resps[2][1]["added"].as_array().unwrap().len(), 1);
        assert!(resps[3][1]["created"]["sub1"]["id"]
            .as_str()
            .unwrap()
            .starts_with("queued-"));
        assert_eq!(transport.sent.lock().unwrap().len(), 1);

        let dl_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/jmap/download/alice@example.com/{imported_id}/msg.eml"
                    ))
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 65536)
            .await
            .unwrap();
        assert_eq!(dl_bytes.as_ref(), raw_eml);

        let sse_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/jmap/events/")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert_eq!(
            sse_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream")
        );

        let store_clone = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = store_clone
                .append_message(AppendRequest {
                    account: "alice@example.com".into(),
                    mailbox: "INBOX".into(),
                    raw: Bytes::from_static(b"Subject: Live Push\r\n\r\nPing"),
                    flags: BTreeSet::new(),
                    internal_date: None,
                })
                .await;
        });

        let mut body_stream = sse_resp.into_body().into_data_stream();
        let chunk = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&chunk);
        assert!(
            text.contains("event: state") && text.contains("StateChange"),
            "sse: {text}"
        );
    }
}

#[cfg(test)]
mod attachment_mime_tests {
    use std::sync::Arc;

    use crate::store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    async fn post_jmap(app: &Router, auth: &str, req: &Value) -> Value {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn upload(app: &Router, auth: &str, data: Vec<u8>, content_type: &str) -> String {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap/upload/alice@example.com/")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Body::from(data))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        json["blobId"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn email_set_create_with_attachment_cc_and_download_round_trip() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        let drafts = store
            .get_mailbox("alice@example.com", "Drafts")
            .await
            .unwrap();
        let app = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ));
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        // Binary PDF-ish payload (every byte value, twice) must survive intact.
        let mut pdf: Vec<u8> = b"%PDF-1.4\n".to_vec();
        pdf.extend((0u8..=255).cycle().take(512));
        pdf.extend_from_slice(b"\n%%EOF\n");
        let blob_id = upload(&app, &auth, pdf.clone(), "application/pdf").await;

        let create_req = json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [["Email/set", {
                "accountId": "alice@example.com",
                "create": {"e1": {
                    "mailboxIds": { drafts.id.to_string(): true },
                    "keywords": {"$draft": true},
                    "from": [{"name": "আলিস", "email": "alice@example.com"}],
                    "to": [
                        {"name": "Bob", "email": "bob@example.com"},
                        {"email": "carol@example.com"}
                    ],
                    "cc": [
                        {"email": "dave@example.com"},
                        {"name": "Erin", "email": "erin@example.com"}
                    ],
                    "bcc": [{"email": "frank@example.com"}],
                    "subject": "রিপোর্ট তৈরি",
                    "inReplyTo": ["parent@example.com"],
                    "references": ["root@example.com", "parent@example.com"],
                    "bodyValues": {"text": {"value": "Hello,\nattached is the report.\nধন্যবাদ"}},
                    "attachments": [{
                        "blobId": blob_id,
                        "name": "report.pdf",
                        "type": "application/pdf"
                    }]
                }}
            }, "c1"]]
        });
        let resp = post_jmap(&app, &auth, &create_req).await;
        let created = &resp["methodResponses"][0][1]["created"]["e1"];
        let email_id = created["id"].as_str().unwrap_or_else(|| {
            panic!(
                "create failed: {}",
                resp["methodResponses"][0][1]["notCreated"]
            )
        });
        let email_uuid = Uuid::parse_str(email_id).unwrap();

        // The stored raw message parses back with everything intact.
        let stored = store
            .get_message_by_id("alice@example.com", email_uuid)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&stored.body);
        assert!(raw.contains("multipart/mixed"), "raw: {raw}");
        assert!(raw.contains("MIME-Version: 1.0"), "raw: {raw}");
        assert!(
            raw.contains("In-Reply-To: <parent@example.com>"),
            "raw: {raw}"
        );
        assert!(
            raw.contains("References: <root@example.com> <parent@example.com>"),
            "raw: {raw}"
        );
        // Bcc must not leak into the stored/sent raw message.
        assert!(!raw.contains("frank@example.com"), "raw: {raw}");

        let parsed = ParsedMime::parse(&stored.body);
        assert_eq!(parsed.subject, "রিপোর্ট তৈরি");
        assert_eq!(parsed.from[0].email, "alice@example.com");
        assert_eq!(parsed.from[0].name.as_deref(), Some("আলিস"));
        let to: Vec<&str> = parsed.to.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(to, ["bob@example.com", "carol@example.com"]);
        let cc: Vec<&str> = parsed.cc.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(cc, ["dave@example.com", "erin@example.com"]);
        assert!(parsed
            .text_body
            .as_deref()
            .unwrap_or_default()
            .contains("attached is the report."));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].filename.as_deref(),
            Some("report.pdf")
        );
        assert_eq!(parsed.attachments[0].content_type, "application/pdf");
        assert_eq!(parsed.attachments[0].size_bytes, pdf.len());

        // Email/get hands out a downloadable attachment blobId.
        let get_req = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [["Email/get", {
                "accountId": "alice@example.com",
                "ids": [email_id]
            }, "g1"]]
        });
        let get_resp = post_jmap(&app, &auth, &get_req).await;
        let email = &get_resp["methodResponses"][0][1]["list"][0];
        assert_eq!(email["hasAttachment"], true);
        let att_blob_id = email["attachments"][0]["blobId"].as_str().unwrap();
        assert_eq!(att_blob_id, format!("{email_id}:att-1"));
        assert_eq!(email["attachments"][0]["name"], "report.pdf");
        assert_eq!(email["attachments"][0]["size"], pdf.len());

        // Downloading that blobId returns the exact uploaded bytes.
        let dl_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/jmap/download/alice@example.com/{}/report.pdf",
                        att_blob_id.replace(':', "%3A")
                    ))
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        assert_eq!(
            dl_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/pdf")
        );
        assert!(dl_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("filename=\"report.pdf\""));
        let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(dl_bytes.as_ref(), pdf.as_slice());
    }

    #[tokio::test]
    async fn email_set_create_body_structure_attachment_and_missing_blob() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        let app = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ));
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        let blob_id = upload(
            &app,
            &auth,
            b"plain attachment bytes".to_vec(),
            "text/plain",
        )
        .await;

        // Attachment referenced only via bodyStructure subParts (with a
        // non-ASCII filename), text body via its partId.
        let req = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [["Email/set", {
                "accountId": "alice@example.com",
                "create": {
                    "good": {
                        "from": [{"email": "alice@example.com"}],
                        "to": [{"email": "bob@example.com"}],
                        "subject": "structure",
                        "bodyStructure": {
                            "type": "multipart/mixed",
                            "subParts": [
                                {"partId": "t", "type": "text/plain"},
                                {
                                    "partId": "a",
                                    "blobId": blob_id,
                                    "name": "নোট.txt",
                                    "type": "text/plain",
                                    "disposition": "attachment"
                                }
                            ]
                        },
                        "bodyValues": {"t": {"value": "see attached"}}
                    },
                    "bad": {
                        "from": [{"email": "alice@example.com"}],
                        "to": [{"email": "bob@example.com"}],
                        "subject": "missing blob",
                        "bodyValues": {"text": {"value": "nope"}},
                        "attachments": [{
                            "blobId": "0000000000000000000000000000000000000000000000000000000000000000",
                            "name": "ghost.bin",
                            "type": "application/octet-stream"
                        }]
                    }
                }
            }, "c1"]]
        });
        let resp = post_jmap(&app, &auth, &req).await;
        let result = &resp["methodResponses"][0][1];
        let good_id = result["created"]["good"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("bodyStructure create failed: {}", result["notCreated"]));
        assert_eq!(result["notCreated"]["bad"]["type"], "blobNotFound");
        assert!(result["created"].get("bad").is_none());

        let stored = store
            .get_message_by_id("alice@example.com", Uuid::parse_str(good_id).unwrap())
            .await
            .unwrap();
        let parsed = ParsedMime::parse(&stored.body);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename.as_deref(), Some("নোট.txt"));
        assert_eq!(
            parsed.attachments[0].size_bytes,
            b"plain attachment bytes".len()
        );
        assert!(parsed
            .text_body
            .as_deref()
            .unwrap_or_default()
            .contains("see attached"));

        // The failed create stored nothing: only the good draft exists.
        let drafts = store
            .get_mailbox("alice@example.com", "Drafts")
            .await
            .unwrap();
        let messages = store
            .list_messages("alice@example.com", drafts.id)
            .await
            .unwrap();
        assert_eq!(messages.len(), 1);
    }

    #[tokio::test]
    async fn upload_over_25_mib_is_rejected_with_413() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        let app = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ));
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap/upload/alice@example.com/")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(vec![0u8; MAX_UPLOAD_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}

#[cfg(test)]
mod submission_tests {
    use std::sync::{Arc, Mutex};

    use crate::store::{Flag, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingTransport {
        sent: Mutex<Vec<SubmissionRequest>>,
    }

    #[async_trait]
    impl SubmissionTransport for RecordingTransport {
        async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
            let id = format!("queued-{}", req.email_id);
            self.sent.lock().unwrap().push(req);
            Ok(id)
        }
    }

    async fn post_jmap(app: &Router, auth: &str, req: &Value) -> Value {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Account with one $draft message in Drafts; returns
    /// (`store`, `drafts_id`, `sent_id`, `draft_email_id`).
    async fn setup() -> (Arc<InMemoryMailStore>, Uuid, Uuid, Uuid) {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        let drafts = store
            .get_mailbox("alice@example.com", "Drafts")
            .await
            .unwrap();
        let sent = store
            .get_mailbox("alice@example.com", "Sent")
            .await
            .unwrap();
        let meta = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "Drafts".into(),
                raw: Bytes::from_static(
                    b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nHello",
                ),
                flags: BTreeSet::from([Flag::Draft]),
                internal_date: None,
            })
            .await
            .unwrap();
        (store, drafts.id, sent.id, meta.id)
    }

    fn submission_req(email_id: Uuid, drafts_id: Uuid, sent_id: Uuid) -> Value {
        json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [["EmailSubmission/set", {
                "accountId": "alice@example.com",
                "create": {"send": {
                    "emailId": email_id.to_string(),
                    "envelope": {
                        "mailFrom": {"email": "alice@example.com"},
                        "rcptTo": [
                            {"email": "bob@example.com"},
                            {"email": "carol@example.com"}
                        ]
                    }
                }},
                "onSuccessUpdateEmail": {"#send": {
                    format!("mailboxIds/{sent_id}"): true,
                    format!("mailboxIds/{drafts_id}"): null,
                    "keywords/$draft": null,
                    "keywords/$seen": true
                }}
            }, "s1"]]
        })
    }

    #[tokio::test]
    async fn submission_on_success_update_moves_draft_to_sent_and_clears_draft() {
        let (store, drafts_id, sent_id, email_id) = setup().await;
        let transport = Arc::new(RecordingTransport::default());
        let app = router(
            JmapState::new(Arc::clone(&store), None, "https://mail.example.com")
                .with_submission_transport(transport.clone()),
        );
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        let resp = post_jmap(&app, &auth, &submission_req(email_id, drafts_id, sent_id)).await;
        let result = &resp["methodResponses"][0][1];
        assert!(result["created"].get("send").is_some(), "{result}");
        assert!(result["notCreated"].as_object().unwrap().is_empty());

        {
            let sent_reqs = transport.sent.lock().unwrap();
            assert_eq!(sent_reqs.len(), 1);
            assert_eq!(sent_reqs[0].from, "alice@example.com");
            assert_eq!(
                sent_reqs[0].rcpt_to,
                vec!["bob@example.com", "carol@example.com"]
            );
        }

        // "#send" resolved to the submitted email: now in Sent,
        // $draft cleared, $seen set.
        let stored = store
            .get_message_by_id("alice@example.com", email_id)
            .await
            .unwrap();
        assert_eq!(stored.meta.mailbox_id, sent_id);
        assert!(!stored.meta.flags.contains(&Flag::Draft));
        assert!(stored.meta.flags.contains(&Flag::Seen));
    }

    #[tokio::test]
    async fn submission_without_transport_is_cannot_send_and_keeps_draft() {
        let (store, drafts_id, sent_id, email_id) = setup().await;
        // No submission transport wired: must not fake success.
        let app = router(JmapState::new(
            Arc::clone(&store),
            None,
            "https://mail.example.com",
        ));
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        let resp = post_jmap(&app, &auth, &submission_req(email_id, drafts_id, sent_id)).await;
        let result = &resp["methodResponses"][0][1];
        assert!(result["created"].get("send").is_none(), "{result}");
        let err = &result["notCreated"]["send"];
        assert_eq!(err["type"], "cannotSend", "{result}");
        assert!(
            err["description"]
                .as_str()
                .unwrap()
                .contains("no outbound SMTP relay configured"),
            "{err}"
        );

        // The failed creation's onSuccessUpdateEmail must not apply.
        let stored = store
            .get_message_by_id("alice@example.com", email_id)
            .await
            .unwrap();
        assert_eq!(stored.meta.mailbox_id, drafts_id);
        assert!(stored.meta.flags.contains(&Flag::Draft));
    }

    #[tokio::test]
    async fn on_success_destroy_resolves_creation_id_and_plain_ids_pass_through() {
        let (store, _drafts_id, _sent_id, email_id) = setup().await;
        let other = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "Drafts".into(),
                raw: Bytes::from_static(b"From: alice@example.com\r\nSubject: Other\r\n\r\nx"),
                flags: BTreeSet::from([Flag::Draft]),
                internal_date: None,
            })
            .await
            .unwrap();
        let transport = Arc::new(RecordingTransport::default());
        let app = router(
            JmapState::new(Arc::clone(&store), None, "https://mail.example.com")
                .with_submission_transport(transport.clone()),
        );
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        let req = json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [["EmailSubmission/set", {
                "accountId": "alice@example.com",
                "create": {"send": {"emailId": email_id.to_string()}},
                "onSuccessDestroyEmail": ["#send", other.id.to_string(), "#missing"]
            }, "s1"]]
        });
        let resp = post_jmap(&app, &auth, &req).await;
        let result = &resp["methodResponses"][0][1];
        assert!(result["created"].get("send").is_some(), "{result}");
        assert_eq!(transport.sent.lock().unwrap().len(), 1);
        assert!(store
            .get_message_by_id("alice@example.com", email_id)
            .await
            .is_err());
        assert!(store
            .get_message_by_id("alice@example.com", other.id)
            .await
            .is_err());
    }
}

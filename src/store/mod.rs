//! Core mailbox, message, UID/MODSEQ, ACL, QRESYNC, quota, MIME parser, event bus, TLS, metrics, and blob/PostgreSQL storage engine for dovecrate.

mod acl;
mod blob;
mod error;
mod events;
mod headers;
mod memory;
mod metrics;
mod mime;
mod password;
mod postgres;
#[allow(clippy::module_inception)]
mod store;
mod tls;
mod types;

pub use acl::{AclEntry, AclRight, AclRights, ALL_STANDARD_RIGHTS};
pub use blob::{
    sha256_hex, BlobStore, CompressionMode, FsBlobStore, InMemoryBlobStore, MemoryBlobStore,
};
pub use error::{StoreError, StoreResult};
pub use events::{EventBus, StoreEvent};
pub use headers::{
    decode_charset_bytes, decode_rfc2047, decode_rfc2231_params, extract_body_text, parse_headers,
    parse_headers_with_limits, split_headers_and_body, MimeLimits,
};
pub use memory::{InMemoryMailStore, DEFAULT_QUOTA_BYTES};
pub use metrics::{MetricProtocol, MetricsRegistry, SessionGuard};
pub use mime::{
    extract_header_fields, extract_mime_part, strip_html_tags, AttachmentMeta, EmailAddress,
    ParsedMime,
};
pub use password::{credential_to_store, hash_password, is_argon2_phc, verify_password};
pub use postgres::PgMailStore;
pub use store::MailStore;
pub use tls::{
    build_tls_server_config, ensure_crypto_provider, load_tls_server_config,
    load_tls_server_config_from_pem,
};
pub use types::{
    AccountAccess, AppendRequest, ConditionalStoreResult, Flag, FlagOperation, FlagUpdate, Mailbox,
    MailboxId, MailboxStatus, MessageId, MessageMeta, ParsedHeaders, Protocol, QuotaUsage,
    SearchQuery, SieveScriptRecord, SpecialUse, StoredMessage, VanishedRecord,
};

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unique identifier for a mailbox.
pub type MailboxId = Uuid;

/// Unique identifier for a stored message.
pub type MessageId = Uuid;

/// Standard IMAP Special-Use mailbox attributes (RFC 6154).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpecialUse {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Junk,
    Archive,
}

impl SpecialUse {
    /// Canonical special-use mailboxes every account must have, in
    /// creation order: `(mailbox name, special use)`. `INBOX` carries
    /// the JMAP `inbox` role; the rest map to RFC 6154 LIST attributes
    /// and JMAP roles of the same name. Auto-created for new accounts
    /// and backfilled for existing accounts that lack any of them
    /// (see `MailStore::ensure_special_mailboxes`).
    pub const DEFAULTS: [(&'static str, Self); 6] = [
        ("INBOX", Self::Inbox),
        ("Sent", Self::Sent),
        ("Drafts", Self::Drafts),
        ("Trash", Self::Trash),
        ("Junk", Self::Junk),
        ("Archive", Self::Archive),
    ];

    /// Parses an RFC 8621 JMAP mailbox role name.
    pub fn from_jmap_role(role: &str) -> Option<Self> {
        match role {
            "inbox" => Some(Self::Inbox),
            "sent" => Some(Self::Sent),
            "drafts" => Some(Self::Drafts),
            "trash" => Some(Self::Trash),
            "junk" => Some(Self::Junk),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }

    /// Parses an RFC 6154 IMAP special-use attribute (e.g. `\\Sent`,
    /// case-insensitive, backslash optional).
    pub fn from_imap_attribute(attr: &str) -> Option<Self> {
        match attr.trim_start_matches('\\').to_ascii_lowercase().as_str() {
            "sent" => Some(Self::Sent),
            "drafts" => Some(Self::Drafts),
            "trash" => Some(Self::Trash),
            "junk" => Some(Self::Junk),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }

    /// Returns the RFC 6154 IMAP LIST attribute string (e.g. `Sent`).
    pub fn imap_attribute(self) -> Option<&'static str> {
        match self {
            Self::Inbox => None,
            Self::Sent => Some(r"\Sent"),
            Self::Drafts => Some(r"\Drafts"),
            Self::Trash => Some(r"\Trash"),
            Self::Junk => Some(r"\Junk"),
            Self::Archive => Some(r"\Archive"),
        }
    }

    /// Returns the RFC 8621 JMAP mailbox role name.
    pub fn jmap_role(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Sent => "sent",
            Self::Drafts => "drafts",
            Self::Trash => "trash",
            Self::Junk => "junk",
            Self::Archive => "archive",
        }
    }
}

/// IMAP message flag or custom keyword.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Flag {
    Seen,
    Answered,
    Flagged,
    Deleted,
    Draft,
    Recent,
    Custom(String),
}

impl Flag {
    /// Parses an IMAP flag atom (case-insensitive for system flags).
    pub fn parse_imap(raw: &str) -> Self {
        match raw.to_ascii_lowercase().as_str() {
            r"\seen" => Self::Seen,
            r"\answered" => Self::Answered,
            r"\flagged" => Self::Flagged,
            r"\deleted" => Self::Deleted,
            r"\draft" => Self::Draft,
            r"\recent" => Self::Recent,
            _ => Self::Custom(raw.to_string()),
        }
    }

    /// Formats the flag for IMAP wire responses.
    pub fn as_imap_str(&self) -> &str {
        match self {
            Self::Seen => r"\Seen",
            Self::Answered => r"\Answered",
            Self::Flagged => r"\Flagged",
            Self::Deleted => r"\Deleted",
            Self::Draft => r"\Draft",
            Self::Recent => r"\Recent",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Formats the flag as a JMAP keyword (RFC 8621 section 4.1.1).
    pub fn as_jmap_keyword(&self) -> &str {
        match self {
            Self::Seen => "$seen",
            Self::Answered => "$answered",
            Self::Flagged => "$flagged",
            Self::Deleted => "$deleted",
            Self::Draft => "$draft",
            Self::Recent => "$recent",
            Self::Custom(s) => s.as_str(),
        }
    }
}

impl fmt::Display for Flag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_imap_str())
    }
}

/// Mailbox metadata record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mailbox {
    pub id: MailboxId,
    pub account: String,
    pub name: String,
    pub special_use: Option<SpecialUse>,
    pub uid_validity: u32,
    pub next_uid: u32,
    pub highest_modseq: u64,
    pub subscribed: bool,
    pub created_at: DateTime<Utc>,
}

/// Summary counters for IMAP STATUS / SELECT and JMAP Mailbox/get.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct MailboxStatus {
    pub messages: u32,
    pub recent: u32,
    pub unseen: u32,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_modseq: u64,
}

/// Parsed common RFC 5322 email headers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedHeaders {
    pub message_id: Option<String>,
    pub subject: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub date: Option<String>,
    pub in_reply_to: Option<String>,
    pub content_type: Option<String>,
    /// All raw headers preserved as `(lowercase_name, value)` pairs.
    pub all: Vec<(String, String)>,
}

/// Stored message metadata (without raw body bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageMeta {
    pub id: MessageId,
    pub account: String,
    pub mailbox_id: MailboxId,
    pub uid: u32,
    pub modseq: u64,
    pub blob_id: String,
    pub size: u64,
    pub internal_date: DateTime<Utc>,
    pub flags: BTreeSet<Flag>,
    pub headers: ParsedHeaders,
}

/// Complete stored message including raw RFC 5322 bytes.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub meta: MessageMeta,
    pub body: Bytes,
}

/// Request payload to append a message into a mailbox.
#[derive(Debug, Clone)]
pub struct AppendRequest {
    pub account: String,
    pub mailbox: String,
    pub raw: Bytes,
    pub flags: BTreeSet<Flag>,
    pub internal_date: Option<DateTime<Utc>>,
}

/// Flag modification mode for IMAP STORE / JMAP Email/set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagOperation {
    Set,
    Add,
    Remove,
}

/// Flag update specification.
#[derive(Debug, Clone)]
pub struct FlagUpdate {
    pub operation: FlagOperation,
    pub flags: BTreeSet<Flag>,
}

/// Structured metadata search query for a mailbox.
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub seen: Option<bool>,
    pub flagged: Option<bool>,
    pub deleted: Option<bool>,
    pub from_contains: Option<String>,
    pub to_contains: Option<String>,
    pub subject_contains: Option<String>,
    pub body_contains: Option<String>,
    pub text_contains: Option<String>,
}

/// Account storage quota usage and limit.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub used_bytes: u64,
    pub limit_bytes: u64,
    pub message_count: u64,
}

/// Stored `ManageSieve` script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SieveScriptRecord {
    pub name: String,
    pub source: String,
    pub active: bool,
    pub updated_at: DateTime<Utc>,
}

/// Result of a CONDSTORE UNCHANGEDSINCE flag update (RFC 7162 section 3.1.3).
#[derive(Debug, Clone, Default)]
pub struct ConditionalStoreResult {
    /// Messages whose flags were updated because their MODSEQ was <= `unchanged_since`.
    pub updated: Vec<MessageMeta>,
    /// UIDs whose MODSEQ exceeded `unchanged_since` and were therefore NOT modified.
    pub modified_uids: Vec<u32>,
}

/// Record of an expunged message UID and the MODSEQ at which it vanished (RFC 7162 QRESYNC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VanishedRecord {
    pub uid: u32,
    pub modseq: u64,
}

/// Client protocol an authentication attempt is for (per-protocol access toggles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Imap,
    Pop3,
    Sieve,
    Dav,
    Jmap,
    /// Exchange `ActiveSync` (EAS) mail sync. There is no separate
    /// `eas_access` column/toggle yet: EAS follows the IMAP toggle
    /// (see `AccountAccess::allows`), matching how Mailcow-style
    /// panels gate `ActiveSync` with mailbox access.
    Eas,
}

/// Per-protocol access toggles for an account (Mailcow `imap_access` etc.).
/// `dav` is stored/enforced by the DAV service (davbay) via provisioning;
/// dovecrate itself serves no DAV, but keeps the flag so mailox has one
/// account row to sync. All default to enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAccess {
    pub imap: bool,
    pub pop3: bool,
    pub sieve: bool,
    pub dav: bool,
    pub jmap: bool,
    /// `ActiveSync` access; mirrors the IMAP toggle when loaded from
    /// PostgreSQL (no dedicated column yet).
    pub eas: bool,
}

impl Default for AccountAccess {
    fn default() -> Self {
        Self {
            imap: true,
            pop3: true,
            sieve: true,
            dav: true,
            jmap: true,
            eas: true,
        }
    }
}

impl Protocol {
    /// App-password protocol names that authorize this protocol.
    /// `imap` also covers POP3/JMAP (mail-access credentials created
    /// before POP3 was a selectable protocol keep working there).
    pub fn app_password_protocols(self) -> &'static [&'static str] {
        match self {
            Protocol::Imap => &["imap"],
            Protocol::Pop3 => &["pop3", "imap"],
            Protocol::Sieve => &["sieve"],
            Protocol::Dav => &["dav"],
            Protocol::Jmap => &["jmap", "imap"],
            Protocol::Eas => &["eas", "activesync", "imap"],
        }
    }
}

impl AccountAccess {
    /// Whether access via `protocol` is enabled.
    pub fn allows(self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::Imap => self.imap,
            Protocol::Pop3 => self.pop3,
            Protocol::Sieve => self.sieve,
            Protocol::Dav => self.dav,
            Protocol::Jmap => self.jmap,
            Protocol::Eas => self.eas && self.imap,
        }
    }
}

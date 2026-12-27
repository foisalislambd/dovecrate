use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast;

use crate::store::acl::{AclEntry, AclRights};
use crate::store::error::StoreResult;
use crate::store::events::StoreEvent;
use crate::store::types::{
    AccountAccess, AppendRequest, ConditionalStoreResult, FlagUpdate, Mailbox, MailboxId,
    MailboxStatus, MessageId, MessageMeta, Protocol, QuotaUsage, SearchQuery, SieveScriptRecord,
    SpecialUse, StoredMessage,
};

/// Core async storage abstraction implemented by in-memory and PostgreSQL backends.
#[async_trait]
pub trait MailStore: Send + Sync + std::fmt::Debug {
    /// Subscribes to live mailbox mutation events for IMAP IDLE and JMAP state updates.
    fn subscribe(&self) -> broadcast::Receiver<StoreEvent>;

    /// Creates an account (with default mailboxes) if it does not already exist.
    /// `password` may be plaintext (hashed with Argon2id before storage; this is
    /// the `[[accounts]]` config path) or an existing Argon2 PHC string (stored
    /// as-is; the mailox provisioning path). Plaintext is never persisted. If the
    /// account exists with a legacy non-PHC stored value, it is migrated to a
    /// hash of `password`; an existing PHC hash is left untouched.
    async fn ensure_account(
        &self,
        email: &str,
        password: &str,
        quota_bytes: u64,
    ) -> StoreResult<()>;

    /// Verifies credentials against the stored Argon2 PHC hash (active accounts
    /// only; no per-protocol check). Prefer `authenticate_for` at protocol edges.
    async fn authenticate(&self, email: &str, password: &str) -> StoreResult<bool>;

    /// Like `authenticate`, plus the account's per-protocol access toggle.
    async fn authenticate_for(
        &self,
        email: &str,
        password: &str,
        protocol: Protocol,
    ) -> StoreResult<bool> {
        Ok(self.authenticate(email, password).await?
            && self.protocol_access(email, protocol).await?)
    }

    /// Whether an existing, active account may use `protocol`
    /// (for token auth paths such as XOAUTH2 that verify credentials elsewhere).
    async fn protocol_access(&self, email: &str, protocol: Protocol) -> StoreResult<bool> {
        let _ = (email, protocol);
        Ok(true)
    }

    /// Returns the per-protocol access toggles for an account.
    async fn account_access(&self, email: &str) -> StoreResult<AccountAccess> {
        let _ = email;
        Ok(AccountAccess::default())
    }

    /// Replaces the per-protocol access toggles for an account.
    async fn set_account_access(&self, email: &str, access: AccountAccess) -> StoreResult<()> {
        let _ = (email, access);
        Err(crate::store::error::StoreError::InvalidArgument(
            "per-protocol access toggles not supported by this store".into(),
        ))
    }

    /// Lists all accounts currently registered in the store.
    async fn list_accounts(&self) -> StoreResult<Vec<String>>;

    /// Upsert an app password (Argon2id PHC hash provisioned by
    /// mailox) for an account, scoped to `protocols`
    /// (imap/pop3/sieve/dav/jmap). `id` is mailox's app-password id,
    /// so re-syncs update in place.
    async fn upsert_app_password(
        &self,
        _id: uuid::Uuid,
        _email: &str,
        _password_hash: &str,
        _protocols: &[String],
        _active: bool,
    ) -> StoreResult<()> {
        Err(crate::store::error::StoreError::InvalidArgument(
            "app passwords not supported by this store".into(),
        ))
    }

    /// Delete an app password by id. Idempotent.
    async fn delete_app_password(&self, _id: uuid::Uuid) -> StoreResult<()> {
        Err(crate::store::error::StoreError::InvalidArgument(
            "app passwords not supported by this store".into(),
        ))
    }

    /// Ensures the account has every canonical special-use mailbox
    /// (`SpecialUse::DEFAULTS`: INBOX, Sent, Drafts, Trash, Junk,
    /// Archive), creating any that are missing and tagging an existing
    /// mailbox that already carries the canonical name (e.g. a plain
    /// `Sent` created by another client) with the special-use role
    /// instead of creating a duplicate. A mailbox that already holds
    /// the role under a different name is left alone. Idempotent;
    /// returns the account's full mailbox list. Called for new
    /// accounts, on `ensure_account` for existing accounts, and after
    /// successful authentication so accounts provisioned directly in
    /// the database (e.g. by mailox) are backfilled on first login.
    async fn ensure_special_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>>;

    /// Sets or clears a mailbox's special-use role. Fails if another
    /// mailbox of the account already holds that role (roles are
    /// unique per account, as JMAP requires).
    async fn set_mailbox_special_use(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<()>;

    /// Creates a new mailbox for an account. Fails if `special_use`
    /// is already held by another mailbox of the account.
    async fn create_mailbox(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<Mailbox>;

    /// Deletes a mailbox (INBOX cannot be deleted).
    async fn delete_mailbox(&self, account: &str, name: &str) -> StoreResult<()>;

    /// Renames a mailbox.
    async fn rename_mailbox(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()>;

    /// Fetches a mailbox by account and name (case-insensitive for INBOX).
    async fn get_mailbox(&self, account: &str, name: &str) -> StoreResult<Mailbox>;

    /// Fetches a mailbox by its UUID.
    async fn get_mailbox_by_id(&self, account: &str, mailbox_id: MailboxId)
        -> StoreResult<Mailbox>;

    /// Lists all mailboxes for an account.
    async fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>>;

    /// Updates the IMAP subscription flag of a mailbox.
    async fn set_subscribed(&self, account: &str, name: &str, subscribed: bool) -> StoreResult<()>;

    /// Returns message/recent/unseen/UID/MODSEQ counters for a mailbox.
    async fn mailbox_status(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<MailboxStatus>;

    /// Appends a message to a mailbox, enforcing account quota and advancing UID & MODSEQ.
    async fn append_message(&self, req: AppendRequest) -> StoreResult<MessageMeta>;

    /// Lists all message metadata records in a mailbox ordered by UID ascending.
    async fn list_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Lists message metadata records whose MODSEQ is strictly greater than `since_modseq`.
    async fn list_messages_since_modseq(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Fetches a single message metadata record by UID.
    async fn get_message_meta(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<MessageMeta>;

    /// Fetches raw RFC 5322 bytes for a message by UID.
    async fn get_message_body(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<Bytes>;

    /// Fetches both metadata and raw body bytes for a message by UID.
    async fn get_message(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<StoredMessage>;

    /// Fetches both metadata and raw body bytes for a message by its UUID.
    async fn get_message_by_id(
        &self,
        account: &str,
        message_id: MessageId,
    ) -> StoreResult<StoredMessage>;

    /// Updates flags on one or more UIDs and returns the updated metadata records.
    async fn update_flags(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Copies messages by UID into `dest_mailbox`, returning newly assigned UIDs.
    async fn copy_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>>;

    /// Moves messages by UID into `dest_mailbox`, returning newly assigned UIDs.
    async fn move_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>>;

    /// Permanently removes all messages marked with \Deleted and returns their UIDs.
    async fn expunge(&self, account: &str, mailbox_id: MailboxId) -> StoreResult<Vec<u32>>;

    /// Permanently removes only the specified UIDs if marked with \Deleted (UIDPLUS UID EXPUNGE).
    async fn expunge_uids(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
    ) -> StoreResult<Vec<u32>>;

    /// Searches messages in a mailbox matching query, returning matching UIDs.
    async fn search_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        query: &SearchQuery,
    ) -> StoreResult<Vec<u32>>;

    /// Returns current quota usage and limit for an account.
    async fn get_quota(&self, account: &str) -> StoreResult<QuotaUsage>;

    /// Updates the quota limit (in bytes) for an account.
    async fn set_quota(&self, account: &str, limit_bytes: u64) -> StoreResult<()>;

    /// Returns the currently active Sieve script for an account, if any.
    async fn get_active_sieve_script(
        &self,
        account: &str,
    ) -> StoreResult<Option<SieveScriptRecord>>;

    /// Stores or replaces a named Sieve script for an account.
    async fn put_sieve_script(&self, account: &str, name: &str, source: &str) -> StoreResult<()>;

    /// Lists all Sieve scripts for an account.
    async fn list_sieve_scripts(&self, account: &str) -> StoreResult<Vec<SieveScriptRecord>>;

    /// Sets the active Sieve script (or deactivates all if name is None).
    async fn set_active_sieve_script(&self, account: &str, name: Option<&str>) -> StoreResult<()>;

    /// Deletes a named Sieve script.
    async fn delete_sieve_script(&self, account: &str, name: &str) -> StoreResult<()>;

    /// Renames a named Sieve script (RFC 5804 RENAMESCRIPT), preserving active status.
    async fn rename_sieve_script(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()>;

    /// Updates flags only on UIDs whose current MODSEQ is <= `unchanged_since` (RFC 7162 CONDSTORE).
    async fn update_flags_unchangedsince(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
        unchanged_since: u64,
    ) -> StoreResult<ConditionalStoreResult>;

    /// Lists UIDs expunged from a mailbox at MODSEQ > `since_modseq` (RFC 7162 QRESYNC).
    async fn list_vanished_since(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<u32>>;

    /// Returns all explicit RFC 4314 ACL entries on a mailbox.
    async fn get_acl(&self, owner: &str, mailbox_id: MailboxId) -> StoreResult<Vec<AclEntry>>;

    /// Sets or modifies an RFC 4314 ACL entry (+rights, -rights, or replacement) for identifier.
    async fn set_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
        rights_spec: &str,
    ) -> StoreResult<AclRights>;

    /// Deletes an explicit RFC 4314 ACL entry for identifier.
    async fn delete_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
    ) -> StoreResult<()>;

    /// Computes the effective RFC 4314 rights requester holds on `mailbox_id`.
    async fn my_rights(&self, requester: &str, mailbox_id: MailboxId) -> StoreResult<AclRights>;

    /// Lists mailboxes owned by other accounts where requester has lookup (l) right.
    async fn list_shared_mailboxes(&self, requester: &str) -> StoreResult<Vec<Mailbox>>;
}

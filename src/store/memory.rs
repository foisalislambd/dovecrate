use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

use crate::store::acl::{AclEntry, AclRight, AclRights};
use crate::store::blob::{BlobStore, MemoryBlobStore};
use crate::store::error::{StoreError, StoreResult};
use crate::store::events::{EventBus, StoreEvent};
use crate::store::headers::{extract_body_text, parse_headers};
use crate::store::password::{credential_to_store, is_argon2_phc, verify_password};
use crate::store::store::MailStore;
use crate::store::types::{
    AccountAccess, AppendRequest, ConditionalStoreResult, Flag, FlagOperation, FlagUpdate, Mailbox,
    MailboxId, MailboxStatus, MessageId, MessageMeta, Protocol, QuotaUsage, SearchQuery,
    SieveScriptRecord, SpecialUse, StoredMessage,
};

/// Default mailbox quota: 1 GiB.
pub const DEFAULT_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
struct AccountState {
    /// Argon2id PHC string; never plaintext.
    password_hash: String,
    /// App passwords: id -> (Argon2id PHC hash, protocols, active).
    app_passwords: HashMap<Uuid, (String, Vec<String>, bool)>,
    access: AccountAccess,
    quota_limit_bytes: u64,
    used_bytes: u64,
    message_count: u64,
    mailboxes: HashMap<MailboxId, Mailbox>,
    mailbox_by_name: HashMap<String, MailboxId>,
    messages: HashMap<MailboxId, BTreeMap<u32, MessageMeta>>,
    vanished: HashMap<MailboxId, BTreeMap<u32, u64>>,
    acls: HashMap<MailboxId, BTreeMap<String, AclRights>>,
    sieve_scripts: BTreeMap<String, SieveScriptRecord>,
}

impl AccountState {
    fn new(email: &str, password: &str, quota_limit_bytes: u64) -> Self {
        let mut state = Self {
            password_hash: password.to_string(),
            app_passwords: HashMap::new(),
            access: AccountAccess::default(),
            quota_limit_bytes,
            used_bytes: 0,
            message_count: 0,
            mailboxes: HashMap::new(),
            mailbox_by_name: HashMap::new(),
            messages: HashMap::new(),
            vanished: HashMap::new(),
            acls: HashMap::new(),
            sieve_scripts: BTreeMap::new(),
        };

        for (idx, (name, special_use)) in SpecialUse::DEFAULTS.into_iter().enumerate() {
            let special_use = Some(special_use);
            let id = Uuid::new_v4();
            let mailbox = Mailbox {
                id,
                account: email.to_string(),
                name: name.to_string(),
                special_use,
                uid_validity: 1000 + (idx as u32),
                next_uid: 1,
                highest_modseq: 1,
                subscribed: true,
                created_at: Utc::now(),
            };
            state
                .mailbox_by_name
                .insert(normalize_mailbox_name(name), id);
            state.mailboxes.insert(id, mailbox);
            state.messages.insert(id, BTreeMap::new());
        }

        state
    }

    /// Creates/tags any missing canonical special-use mailboxes.
    /// Returns ids of mailboxes created or re-tagged (for events).
    fn ensure_special_mailboxes(&mut self, email: &str) -> Vec<MailboxId> {
        let mut changed = Vec::new();
        for (idx, (name, special_use)) in SpecialUse::DEFAULTS.into_iter().enumerate() {
            if self
                .mailboxes
                .values()
                .any(|mb| mb.special_use == Some(special_use))
            {
                continue;
            }
            // A mailbox already carrying the canonical name (created
            // by a client without SPECIAL-USE) gets the role instead
            // of a duplicate mailbox appearing next to it.
            let existing = self
                .mailboxes
                .values()
                .find(|mb| mb.name.eq_ignore_ascii_case(name) && mb.special_use.is_none())
                .map(|mb| mb.id);
            if existing.is_none()
                && self
                    .mailboxes
                    .values()
                    .any(|mb| mb.name.eq_ignore_ascii_case(name))
            {
                // Canonical name is taken by a mailbox holding a
                // different role; leave both alone rather than
                // stealing the role or creating a name clash.
                continue;
            }
            if let Some(id) = existing {
                if let Some(mb) = self.mailboxes.get_mut(&id) {
                    mb.special_use = Some(special_use);
                }
                changed.push(id);
                continue;
            }
            let id = Uuid::new_v4();
            let mailbox = Mailbox {
                id,
                account: email.to_string(),
                name: name.to_string(),
                special_use: Some(special_use),
                uid_validity: 1000 + (idx as u32),
                next_uid: 1,
                highest_modseq: 1,
                subscribed: true,
                created_at: Utc::now(),
            };
            self.mailbox_by_name
                .insert(normalize_mailbox_name(name), id);
            self.mailboxes.insert(id, mailbox);
            self.messages.insert(id, BTreeMap::new());
            changed.push(id);
        }
        changed
    }
}

pub(crate) fn normalize_account(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

pub(crate) fn normalize_mailbox_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name.trim().to_string()
    }
}

/// Thread-safe in-memory metadata store paired with any `BlobStore`
/// (e.g. `MemoryBlobStore` for tests or `FsBlobStore` for persistent bodies).
#[derive(Debug, Clone)]
pub struct InMemoryMailStore<B: BlobStore = MemoryBlobStore> {
    accounts: Arc<RwLock<HashMap<String, AccountState>>>,
    blobs: Arc<B>,
    events: EventBus,
}

impl InMemoryMailStore<MemoryBlobStore> {
    /// Creates an in-memory store backed by `MemoryBlobStore`.
    pub fn new() -> Self {
        Self::with_blob_store(MemoryBlobStore::new())
    }
}

impl Default for InMemoryMailStore<MemoryBlobStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: BlobStore> InMemoryMailStore<B> {
    /// Creates a store backed by the provided `BlobStore`.
    pub fn with_blob_store(blobs: B) -> Self {
        Self {
            accounts: Arc::new(RwLock::new(HashMap::new())),
            blobs: Arc::new(blobs),
            events: EventBus::default(),
        }
    }

    /// Returns a reference to the underlying blob store.
    pub fn blob_store(&self) -> &B {
        &self.blobs
    }

    async fn authenticate_inner(
        &self,
        email: &str,
        password: &str,
        protocol: Option<Protocol>,
    ) -> StoreResult<bool> {
        let key = normalize_account(email);
        let hashes: Vec<String> = {
            let guard = self.accounts.read().await;
            match guard.get(&key) {
                Some(acc) => {
                    let mut hashes = vec![acc.password_hash.clone()];
                    for (hash, protocols, active) in acc.app_passwords.values() {
                        let scoped = match protocol {
                            None => true,
                            Some(proto) => proto
                                .app_password_protocols()
                                .iter()
                                .any(|name| protocols.iter().any(|p| p == name)),
                        };
                        if *active && scoped {
                            hashes.push(hash.clone());
                        }
                    }
                    hashes
                }
                None => Vec::new(),
            }
        };
        // Argon2 verify is CPU-heavy; keep it off the async worker threads.
        let candidate = password.to_string();
        Ok(tokio::task::spawn_blocking(move || {
            if hashes.is_empty() {
                return verify_password("", &candidate);
            }
            hashes.iter().any(|h| verify_password(h, &candidate))
        })
        .await
        .unwrap_or(false))
    }
}

#[async_trait]
impl<B: BlobStore + 'static> MailStore for InMemoryMailStore<B> {
    fn subscribe(&self) -> broadcast::Receiver<StoreEvent> {
        self.events.subscribe()
    }

    async fn ensure_account(
        &self,
        email: &str,
        password: &str,
        quota_bytes: u64,
    ) -> StoreResult<()> {
        let key = normalize_account(email);
        let stored = credential_to_store(password)?;
        let mut guard = self.accounts.write().await;
        match guard.get_mut(&key) {
            // Migrate a legacy non-PHC stored value; never overwrite a PHC hash
            // (it may have been provisioned/rotated outside the bootstrap config).
            Some(acc) => {
                if !is_argon2_phc(&acc.password_hash) {
                    acc.password_hash = stored;
                }
                // Backfill special-use mailboxes for accounts created
                // before they were auto-provisioned (or whose folders
                // were removed out of band).
                acc.ensure_special_mailboxes(&key);
            }
            None => {
                guard.insert(key.clone(), AccountState::new(&key, &stored, quota_bytes));
            }
        }
        Ok(())
    }

    async fn authenticate(&self, email: &str, password: &str) -> StoreResult<bool> {
        self.authenticate_inner(email, password, None).await
    }

    async fn authenticate_for(
        &self,
        email: &str,
        password: &str,
        protocol: Protocol,
    ) -> StoreResult<bool> {
        let ok = self
            .authenticate_inner(email, password, Some(protocol))
            .await?
            && self.protocol_access(email, protocol).await?;
        if ok {
            // First-login backfill for accounts provisioned outside
            // ensure_account; idempotent and cheap when complete.
            let _ = self.ensure_special_mailboxes(email).await;
        }
        Ok(ok)
    }

    async fn upsert_app_password(
        &self,
        id: Uuid,
        email: &str,
        password_hash: &str,
        protocols: &[String],
        active: bool,
    ) -> StoreResult<()> {
        let key = normalize_account(email);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        acc.app_passwords.insert(
            id,
            (
                password_hash.to_string(),
                protocols.iter().map(|p| p.to_ascii_lowercase()).collect(),
                active,
            ),
        );
        Ok(())
    }

    async fn delete_app_password(&self, id: Uuid) -> StoreResult<()> {
        let mut guard = self.accounts.write().await;
        for acc in guard.values_mut() {
            acc.app_passwords.remove(&id);
        }
        Ok(())
    }

    async fn protocol_access(&self, email: &str, protocol: Protocol) -> StoreResult<bool> {
        let key = normalize_account(email);
        let guard = self.accounts.read().await;
        Ok(guard
            .get(&key)
            .is_some_and(|acc| acc.access.allows(protocol)))
    }

    async fn account_access(&self, email: &str) -> StoreResult<AccountAccess> {
        let key = normalize_account(email);
        let guard = self.accounts.read().await;
        guard
            .get(&key)
            .map(|acc| acc.access)
            .ok_or(StoreError::AccountNotFound(key))
    }

    async fn set_account_access(&self, email: &str, access: AccountAccess) -> StoreResult<()> {
        let key = normalize_account(email);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        acc.access = access;
        Ok(())
    }

    async fn list_accounts(&self) -> StoreResult<Vec<String>> {
        let guard = self.accounts.read().await;
        let mut list: Vec<String> = guard.keys().cloned().collect();
        list.sort();
        Ok(list)
    }

    async fn ensure_special_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>> {
        let key = normalize_account(account);
        let (changed, mut list) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
            let changed = acc.ensure_special_mailboxes(&key);
            let list: Vec<Mailbox> = acc.mailboxes.values().cloned().collect();
            (changed, list)
        };
        for mailbox_id in changed {
            self.events.publish(StoreEvent::MailboxChanged {
                account: key.clone(),
                mailbox_id,
            });
        }
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    async fn set_mailbox_special_use(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let id = *acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or_else(|| StoreError::MailboxNotFound(norm_name.clone()))?;
        if let Some(su) = special_use {
            if acc
                .mailboxes
                .values()
                .any(|mb| mb.id != id && mb.special_use == Some(su))
            {
                return Err(StoreError::InvalidArgument(format!(
                    "special-use role {} is already assigned to another mailbox",
                    su.jmap_role()
                )));
            }
        }
        if let Some(mb) = acc.mailboxes.get_mut(&id) {
            mb.special_use = special_use;
        }
        drop(guard);
        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: id,
        });
        Ok(())
    }

    async fn create_mailbox(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        if norm_name.is_empty() {
            return Err(StoreError::InvalidArgument(
                "mailbox name cannot be empty".into(),
            ));
        }

        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        if acc.mailbox_by_name.contains_key(&norm_name) {
            return Err(StoreError::MailboxAlreadyExists(norm_name));
        }
        if let Some(su) = special_use {
            if acc.mailboxes.values().any(|mb| mb.special_use == Some(su)) {
                return Err(StoreError::InvalidArgument(format!(
                    "special-use role {} is already assigned to another mailbox",
                    su.jmap_role()
                )));
            }
        }

        let id = Uuid::new_v4();
        let uid_validity = (Utc::now().timestamp() as u32).max(1);
        let mailbox = Mailbox {
            id,
            account: key.clone(),
            name: norm_name.clone(),
            special_use,
            uid_validity,
            next_uid: 1,
            highest_modseq: 1,
            subscribed: true,
            created_at: Utc::now(),
        };

        acc.mailbox_by_name.insert(norm_name, id);
        acc.mailboxes.insert(id, mailbox.clone());
        acc.messages.insert(id, BTreeMap::new());
        drop(guard);

        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: id,
        });
        Ok(mailbox)
    }

    async fn delete_mailbox(&self, account: &str, name: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        if norm_name == "INBOX" {
            return Err(StoreError::InvalidArgument("cannot delete INBOX".into()));
        }

        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        let id = *acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or_else(|| StoreError::MailboxNotFound(norm_name.clone()))?;
        if let Some(su) = acc.mailboxes.get(&id).and_then(|mb| mb.special_use) {
            return Err(StoreError::InvalidArgument(format!(
                "cannot delete special-use mailbox {norm_name} ({})",
                su.jmap_role()
            )));
        }
        acc.mailbox_by_name.remove(&norm_name);
        acc.mailboxes.remove(&id);
        if let Some(msgs) = acc.messages.remove(&id) {
            for msg in msgs.values() {
                acc.used_bytes = acc.used_bytes.saturating_sub(msg.size);
                acc.message_count = acc.message_count.saturating_sub(1);
            }
        }
        drop(guard);

        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: id,
        });
        Ok(())
    }

    async fn rename_mailbox(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()> {
        let key = normalize_account(account);
        let old_norm = normalize_mailbox_name(old_name);
        let new_norm = normalize_mailbox_name(new_name);
        if old_norm == "INBOX" {
            return Err(StoreError::InvalidArgument("cannot rename INBOX".into()));
        }
        if new_norm.is_empty() {
            return Err(StoreError::InvalidArgument(
                "new mailbox name cannot be empty".into(),
            ));
        }

        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        if acc.mailbox_by_name.contains_key(&new_norm) {
            return Err(StoreError::MailboxAlreadyExists(new_norm));
        }
        let id = *acc
            .mailbox_by_name
            .get(&old_norm)
            .ok_or_else(|| StoreError::MailboxNotFound(old_norm.clone()))?;
        if let Some(su) = acc.mailboxes.get(&id).and_then(|mb| mb.special_use) {
            return Err(StoreError::InvalidArgument(format!(
                "cannot rename special-use mailbox {old_norm} ({})",
                su.jmap_role()
            )));
        }
        acc.mailbox_by_name.remove(&old_norm);
        acc.mailbox_by_name.insert(new_norm.clone(), id);
        if let Some(mb) = acc.mailboxes.get_mut(&id) {
            mb.name = new_norm;
        }
        drop(guard);

        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: id,
        });
        Ok(())
    }

    async fn get_mailbox(&self, account: &str, name: &str) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let id = acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or(StoreError::MailboxNotFound(norm_name))?;
        acc.mailboxes
            .get(id)
            .cloned()
            .ok_or_else(|| StoreError::MailboxNotFound(id.to_string()))
    }

    async fn get_mailbox_by_id(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        acc.mailboxes
            .get(&mailbox_id)
            .cloned()
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))
    }

    async fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let mut list: Vec<Mailbox> = acc.mailboxes.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    async fn set_subscribed(&self, account: &str, name: &str, subscribed: bool) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let id = *acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or(StoreError::MailboxNotFound(norm_name))?;
        if let Some(mb) = acc.mailboxes.get_mut(&id) {
            mb.subscribed = subscribed;
        }
        drop(guard);

        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: id,
        });
        Ok(())
    }

    async fn mailbox_status(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<MailboxStatus> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let mb = acc
            .mailboxes
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let messages = msgs.len() as u32;
        let recent = msgs
            .values()
            .filter(|m| m.flags.contains(&Flag::Recent))
            .count() as u32;
        let unseen = msgs
            .values()
            .filter(|m| !m.flags.contains(&Flag::Seen))
            .count() as u32;

        Ok(MailboxStatus {
            messages,
            recent,
            unseen,
            uid_validity: mb.uid_validity,
            uid_next: mb.next_uid,
            highest_modseq: mb.highest_modseq,
        })
    }

    async fn append_message(&self, req: AppendRequest) -> StoreResult<MessageMeta> {
        let key = normalize_account(&req.account);
        let mb_name = normalize_mailbox_name(&req.mailbox);
        let size = req.raw.len() as u64;
        let headers = parse_headers(&req.raw);
        // Quota pre-check so a rejected append does not orphan a blob;
        // the authoritative check repeats under the write lock below.
        {
            let guard = self.accounts.read().await;
            let acc = guard
                .get(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
            if acc.used_bytes.saturating_add(size) > acc.quota_limit_bytes {
                return Err(StoreError::QuotaExceeded {
                    used: acc.used_bytes,
                    requested: size,
                    limit: acc.quota_limit_bytes,
                });
            }
        }
        let blob_id = self.blobs.put(req.raw).await?;

        let (meta, exists) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            if acc.used_bytes.saturating_add(size) > acc.quota_limit_bytes {
                return Err(StoreError::QuotaExceeded {
                    used: acc.used_bytes,
                    requested: size,
                    limit: acc.quota_limit_bytes,
                });
            }

            let mailbox_id = *acc
                .mailbox_by_name
                .get(&mb_name)
                .ok_or(StoreError::MailboxNotFound(mb_name))?;

            let mb = acc
                .mailboxes
                .get_mut(&mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

            let uid = mb.next_uid;
            mb.next_uid += 1;
            mb.highest_modseq += 1;
            let modseq = mb.highest_modseq;

            let meta = MessageMeta {
                id: Uuid::new_v4(),
                account: key.clone(),
                mailbox_id,
                uid,
                modseq,
                blob_id,
                size,
                internal_date: req.internal_date.unwrap_or_else(Utc::now),
                flags: req.flags,
                headers,
            };

            let map = acc.messages.entry(mailbox_id).or_default();
            map.insert(uid, meta.clone());
            let exists = map.len() as u32;
            acc.used_bytes += size;
            acc.message_count += 1;
            (meta, exists)
        };

        self.events.publish(StoreEvent::MessageAppended {
            account: key,
            mailbox_id: meta.mailbox_id,
            uid: meta.uid,
            modseq: meta.modseq,
            exists,
        });

        Ok(meta)
    }

    async fn list_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        Ok(msgs.values().cloned().collect())
    }

    async fn list_messages_since_modseq(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        Ok(msgs
            .values()
            .filter(|m| m.modseq > since_modseq)
            .cloned()
            .collect())
    }

    async fn get_message_meta(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<MessageMeta> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        msgs.get(&uid)
            .cloned()
            .ok_or(StoreError::MessageNotFound(uid))
    }

    async fn get_message_body(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<Bytes> {
        let meta = self.get_message_meta(account, mailbox_id, uid).await?;
        self.blobs.get(&meta.blob_id).await
    }

    async fn get_message(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<StoredMessage> {
        let meta = self.get_message_meta(account, mailbox_id, uid).await?;
        let body = self.blobs.get(&meta.blob_id).await?;
        Ok(StoredMessage { meta, body })
    }

    async fn get_message_by_id(
        &self,
        account: &str,
        message_id: MessageId,
    ) -> StoreResult<StoredMessage> {
        let key = normalize_account(account);
        let meta = {
            let guard = self.accounts.read().await;
            let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
            acc.messages
                .values()
                .flat_map(BTreeMap::values)
                .find(|m| m.id == message_id)
                .cloned()
                .ok_or_else(|| StoreError::MessageIdNotFound(message_id.to_string()))?
        };
        let body = self.blobs.get(&meta.blob_id).await?;
        Ok(StoredMessage { meta, body })
    }

    async fn update_flags(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let (updated, changed_uids, highest_modseq) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
            let mb = acc
                .mailboxes
                .get_mut(&mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

            let mut updated = Vec::new();
            let mut changed_uids = Vec::new();
            let msgs = acc
                .messages
                .get_mut(&mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

            for &uid in uids {
                if let Some(msg) = msgs.get_mut(&uid) {
                    match update.operation {
                        FlagOperation::Set => {
                            msg.flags.clone_from(&update.flags);
                        }
                        FlagOperation::Add => {
                            for f in &update.flags {
                                msg.flags.insert(f.clone());
                            }
                        }
                        FlagOperation::Remove => {
                            for f in &update.flags {
                                msg.flags.remove(f);
                            }
                        }
                    }
                    mb.highest_modseq += 1;
                    msg.modseq = mb.highest_modseq;
                    changed_uids.push(uid);
                    updated.push(msg.clone());
                }
            }
            (updated, changed_uids, mb.highest_modseq)
        };

        if !changed_uids.is_empty() {
            self.events.publish(StoreEvent::FlagsChanged {
                account: key,
                mailbox_id,
                uids: changed_uids,
                highest_modseq,
            });
        }

        Ok(updated)
    }

    async fn copy_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let dest_name = normalize_mailbox_name(dest_mailbox);

        let (new_uids, dest_id, highest_modseq, dest_exists) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            let dest_id = *acc
                .mailbox_by_name
                .get(&dest_name)
                .ok_or(StoreError::MailboxNotFound(dest_name))?;

            let src_msgs: Vec<MessageMeta> = {
                let src = acc
                    .messages
                    .get(&src_mailbox_id)
                    .ok_or_else(|| StoreError::MailboxNotFound(src_mailbox_id.to_string()))?;
                uids.iter().filter_map(|u| src.get(u).cloned()).collect()
            };

            let added_bytes: u64 = src_msgs.iter().map(|m| m.size).sum();
            if acc.used_bytes.saturating_add(added_bytes) > acc.quota_limit_bytes {
                return Err(StoreError::QuotaExceeded {
                    used: acc.used_bytes,
                    requested: added_bytes,
                    limit: acc.quota_limit_bytes,
                });
            }

            let mut new_uids = Vec::with_capacity(src_msgs.len());
            for mut msg in src_msgs {
                let mb = acc
                    .mailboxes
                    .get_mut(&dest_id)
                    .ok_or_else(|| StoreError::MailboxNotFound(dest_id.to_string()))?;
                let uid = mb.next_uid;
                mb.next_uid += 1;
                mb.highest_modseq += 1;

                msg.id = Uuid::new_v4();
                msg.mailbox_id = dest_id;
                msg.uid = uid;
                msg.modseq = mb.highest_modseq;

                acc.messages.entry(dest_id).or_default().insert(uid, msg);
                acc.message_count += 1;
                new_uids.push(uid);
            }
            acc.used_bytes += added_bytes;
            let highest_modseq = acc.mailboxes[&dest_id].highest_modseq;
            let dest_exists = acc.messages.get(&dest_id).map_or(0, BTreeMap::len) as u32;
            (new_uids, dest_id, highest_modseq, dest_exists)
        };

        if let Some(&last_uid) = new_uids.last() {
            self.events.publish(StoreEvent::MessageAppended {
                account: key,
                mailbox_id: dest_id,
                uid: last_uid,
                modseq: highest_modseq,
                exists: dest_exists,
            });
        }

        Ok(new_uids)
    }

    async fn move_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let dest_name = normalize_mailbox_name(dest_mailbox);

        let (new_uids, removed_uids, dest_id, src_modseq, dest_modseq, dest_exists) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            let dest_id = *acc
                .mailbox_by_name
                .get(&dest_name)
                .ok_or(StoreError::MailboxNotFound(dest_name))?;

            let mut moved = Vec::new();
            let mut removed_uids = Vec::new();
            {
                let src = acc
                    .messages
                    .get_mut(&src_mailbox_id)
                    .ok_or_else(|| StoreError::MailboxNotFound(src_mailbox_id.to_string()))?;
                for &uid in uids {
                    if let Some(msg) = src.remove(&uid) {
                        moved.push(msg);
                        removed_uids.push(uid);
                    }
                }
            }

            let src_modseq = if let Some(src_mb) = acc.mailboxes.get_mut(&src_mailbox_id) {
                if !removed_uids.is_empty() {
                    src_mb.highest_modseq += 1;
                    let v = acc.vanished.entry(src_mailbox_id).or_default();
                    for &uid in &removed_uids {
                        v.insert(uid, src_mb.highest_modseq);
                    }
                }
                src_mb.highest_modseq
            } else {
                1
            };

            let mut new_uids = Vec::with_capacity(moved.len());
            for mut msg in moved {
                let mb = acc
                    .mailboxes
                    .get_mut(&dest_id)
                    .ok_or_else(|| StoreError::MailboxNotFound(dest_id.to_string()))?;
                let uid = mb.next_uid;
                mb.next_uid += 1;
                mb.highest_modseq += 1;

                msg.mailbox_id = dest_id;
                msg.uid = uid;
                msg.modseq = mb.highest_modseq;

                acc.messages.entry(dest_id).or_default().insert(uid, msg);
                new_uids.push(uid);
            }
            let dest_modseq = acc.mailboxes[&dest_id].highest_modseq;
            let dest_exists = acc.messages.get(&dest_id).map_or(0, BTreeMap::len) as u32;
            (
                new_uids,
                removed_uids,
                dest_id,
                src_modseq,
                dest_modseq,
                dest_exists,
            )
        };

        if !removed_uids.is_empty() {
            self.events.publish(StoreEvent::MessagesExpunged {
                account: key.clone(),
                mailbox_id: src_mailbox_id,
                uids: removed_uids,
                highest_modseq: src_modseq,
            });
        }
        if let Some(&last_uid) = new_uids.last() {
            self.events.publish(StoreEvent::MessageAppended {
                account: key,
                mailbox_id: dest_id,
                uid: last_uid,
                modseq: dest_modseq,
                exists: dest_exists,
            });
        }

        Ok(new_uids)
    }

    async fn expunge(&self, account: &str, mailbox_id: MailboxId) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let (expunged, highest_modseq) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            let msgs = acc
                .messages
                .get_mut(&mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

            let to_remove: Vec<u32> = msgs
                .iter()
                .filter(|(_, m)| m.flags.contains(&Flag::Deleted))
                .map(|(&uid, _)| uid)
                .collect();

            for &uid in &to_remove {
                if let Some(msg) = msgs.remove(&uid) {
                    acc.used_bytes = acc.used_bytes.saturating_sub(msg.size);
                    acc.message_count = acc.message_count.saturating_sub(1);
                }
            }

            let highest_modseq = if let Some(mb) = acc.mailboxes.get_mut(&mailbox_id) {
                if !to_remove.is_empty() {
                    mb.highest_modseq += 1;
                    let v = acc.vanished.entry(mailbox_id).or_default();
                    for &uid in &to_remove {
                        v.insert(uid, mb.highest_modseq);
                    }
                }
                mb.highest_modseq
            } else {
                1
            };

            (to_remove, highest_modseq)
        };

        if !expunged.is_empty() {
            self.events.publish(StoreEvent::MessagesExpunged {
                account: key,
                mailbox_id,
                uids: expunged.clone(),
                highest_modseq,
            });
        }

        Ok(expunged)
    }

    async fn expunge_uids(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let (expunged, highest_modseq) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            let msgs = acc
                .messages
                .get_mut(&mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

            let mut removed = Vec::new();
            for &uid in uids {
                if msgs
                    .get(&uid)
                    .is_some_and(|m| m.flags.contains(&Flag::Deleted))
                {
                    if let Some(msg) = msgs.remove(&uid) {
                        acc.used_bytes = acc.used_bytes.saturating_sub(msg.size);
                        acc.message_count = acc.message_count.saturating_sub(1);
                        removed.push(uid);
                    }
                }
            }

            let highest_modseq = if let Some(mb) = acc.mailboxes.get_mut(&mailbox_id) {
                if !removed.is_empty() {
                    mb.highest_modseq += 1;
                    let v = acc.vanished.entry(mailbox_id).or_default();
                    for &uid in &removed {
                        v.insert(uid, mb.highest_modseq);
                    }
                }
                mb.highest_modseq
            } else {
                1
            };
            (removed, highest_modseq)
        };

        if !expunged.is_empty() {
            self.events.publish(StoreEvent::MessagesExpunged {
                account: key,
                mailbox_id,
                uids: expunged.clone(),
                highest_modseq,
            });
        }

        Ok(expunged)
    }

    async fn search_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        query: &SearchQuery,
    ) -> StoreResult<Vec<u32>> {
        let messages = self.list_messages(account, mailbox_id).await?;
        let mut matched = Vec::new();

        for msg in messages {
            if let Some(seen) = query.seen {
                if msg.flags.contains(&Flag::Seen) != seen {
                    continue;
                }
            }
            if let Some(flagged) = query.flagged {
                if msg.flags.contains(&Flag::Flagged) != flagged {
                    continue;
                }
            }
            if let Some(deleted) = query.deleted {
                if msg.flags.contains(&Flag::Deleted) != deleted {
                    continue;
                }
            }
            if let Some(from) = &query.from_contains {
                if !msg
                    .headers
                    .from
                    .to_ascii_lowercase()
                    .contains(&from.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if let Some(to) = &query.to_contains {
                let needle = to.to_ascii_lowercase();
                if !msg
                    .headers
                    .to
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&needle))
                {
                    continue;
                }
            }
            if let Some(subj) = &query.subject_contains {
                if !msg
                    .headers
                    .subject
                    .to_ascii_lowercase()
                    .contains(&subj.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if query.body_contains.is_some() || query.text_contains.is_some() {
                let raw = self.blobs.get(&msg.blob_id).await?;
                let body_lower = extract_body_text(&raw).to_ascii_lowercase();
                if let Some(needle) = &query.body_contains {
                    if !body_lower.contains(&needle.to_ascii_lowercase()) {
                        continue;
                    }
                }
                if let Some(needle) = &query.text_contains {
                    let needle_lower = needle.to_ascii_lowercase();
                    let raw_lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                    if !raw_lower.contains(&needle_lower) {
                        continue;
                    }
                }
            }

            matched.push(msg.uid);
        }

        Ok(matched)
    }

    async fn get_quota(&self, account: &str) -> StoreResult<QuotaUsage> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        // Report usage computed from the messages actually stored,
        // not the enforcement counters, so IMAP GETQUOTA / JMAP
        // Quota/get can never drift from reality.
        let mut used_bytes = 0_u64;
        let mut message_count = 0_u64;
        for msgs in acc.messages.values() {
            for msg in msgs.values() {
                used_bytes = used_bytes.saturating_add(msg.size);
                message_count += 1;
            }
        }
        Ok(QuotaUsage {
            used_bytes,
            limit_bytes: acc.quota_limit_bytes,
            message_count,
        })
    }

    async fn set_quota(&self, account: &str, limit_bytes: u64) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        acc.quota_limit_bytes = limit_bytes;
        Ok(())
    }

    async fn get_active_sieve_script(
        &self,
        account: &str,
    ) -> StoreResult<Option<SieveScriptRecord>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        Ok(acc.sieve_scripts.values().find(|s| s.active).cloned())
    }

    async fn put_sieve_script(&self, account: &str, name: &str, source: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        let was_active = acc
            .sieve_scripts
            .get(name)
            .is_some_and(|existing| existing.active);
        acc.sieve_scripts.insert(
            name.to_string(),
            SieveScriptRecord {
                name: name.to_string(),
                source: source.to_string(),
                active: was_active,
                updated_at: Utc::now(),
            },
        );
        Ok(())
    }

    async fn list_sieve_scripts(&self, account: &str) -> StoreResult<Vec<SieveScriptRecord>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        Ok(acc.sieve_scripts.values().cloned().collect())
    }

    async fn set_active_sieve_script(&self, account: &str, name: Option<&str>) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;

        if let Some(target) = name {
            if !acc.sieve_scripts.contains_key(target) {
                return Err(StoreError::ScriptNotFound(target.to_string()));
            }
        }

        for (script_name, rec) in &mut acc.sieve_scripts {
            rec.active = name.is_some_and(|target| target == script_name);
        }
        Ok(())
    }

    async fn delete_sieve_script(&self, account: &str, name: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        acc.sieve_scripts
            .remove(name)
            .ok_or_else(|| StoreError::ScriptNotFound(name.to_string()))?;
        Ok(())
    }

    async fn rename_sieve_script(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        if old_name == new_name {
            if acc.sieve_scripts.contains_key(old_name) {
                return Ok(());
            }
            return Err(StoreError::ScriptNotFound(old_name.to_string()));
        }
        if acc.sieve_scripts.contains_key(new_name) {
            return Err(StoreError::ScriptAlreadyExists(new_name.to_string()));
        }
        let mut rec = acc
            .sieve_scripts
            .remove(old_name)
            .ok_or_else(|| StoreError::ScriptNotFound(old_name.to_string()))?;
        rec.name = new_name.to_string();
        rec.updated_at = Utc::now();
        acc.sieve_scripts.insert(new_name.to_string(), rec);
        Ok(())
    }

    async fn update_flags_unchangedsince(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
        unchanged_since: u64,
    ) -> StoreResult<ConditionalStoreResult> {
        let key = normalize_account(account);
        let (result, changed_uids, highest_modseq) = {
            let mut guard = self.accounts.write().await;
            let acc = guard
                .get_mut(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

            if !acc.mailboxes.contains_key(&mailbox_id) {
                return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
            }

            let mut updated = Vec::new();
            let mut modified_uids = Vec::new();
            let mut changed_uids = Vec::new();

            let next_modseq = acc.mailboxes[&mailbox_id].highest_modseq + 1;
            let mut any_changed = false;

            {
                let msgs = acc
                    .messages
                    .get_mut(&mailbox_id)
                    .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

                for &uid in uids {
                    if let Some(msg) = msgs.get_mut(&uid) {
                        if msg.modseq > unchanged_since {
                            modified_uids.push(uid);
                            continue;
                        }
                        match update.operation {
                            FlagOperation::Set => msg.flags.clone_from(&update.flags),
                            FlagOperation::Add => {
                                for flag in &update.flags {
                                    msg.flags.insert(flag.clone());
                                }
                            }
                            FlagOperation::Remove => {
                                for flag in &update.flags {
                                    msg.flags.remove(flag);
                                }
                            }
                        }
                        msg.modseq = next_modseq;
                        any_changed = true;
                        changed_uids.push(uid);
                        updated.push(msg.clone());
                    }
                }
            }

            if any_changed {
                if let Some(mb) = acc.mailboxes.get_mut(&mailbox_id) {
                    mb.highest_modseq = next_modseq;
                }
            }
            let highest_modseq = acc.mailboxes[&mailbox_id].highest_modseq;
            (
                ConditionalStoreResult {
                    updated,
                    modified_uids,
                },
                changed_uids,
                highest_modseq,
            )
        };

        if !changed_uids.is_empty() {
            self.events.publish(StoreEvent::FlagsChanged {
                account: key,
                mailbox_id,
                uids: changed_uids,
                highest_modseq,
            });
        }

        Ok(result)
    }

    async fn list_vanished_since(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        if !acc.mailboxes.contains_key(&mailbox_id) {
            return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
        }
        let mut uids: Vec<u32> = acc
            .vanished
            .get(&mailbox_id)
            .map(|m| {
                m.iter()
                    .filter(|(_, &ms)| ms > since_modseq)
                    .map(|(&uid, _)| uid)
                    .collect()
            })
            .unwrap_or_default();
        uids.sort_unstable();
        Ok(uids)
    }

    async fn get_acl(&self, owner: &str, mailbox_id: MailboxId) -> StoreResult<Vec<AclEntry>> {
        let key = normalize_account(owner);
        let guard = self.accounts.read().await;
        let acc = guard.get(&key).ok_or(StoreError::AccountNotFound(key))?;
        if !acc.mailboxes.contains_key(&mailbox_id) {
            return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
        }
        let mut entries = vec![AclEntry {
            identifier: normalize_account(owner),
            rights: AclRights::all(),
        }];
        if let Some(map) = acc.acls.get(&mailbox_id) {
            for (ident, rights) in map {
                if ident != &normalize_account(owner) {
                    entries.push(AclEntry {
                        identifier: ident.clone(),
                        rights: rights.clone(),
                    });
                }
            }
        }
        Ok(entries)
    }

    async fn set_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
        rights_spec: &str,
    ) -> StoreResult<AclRights> {
        let key = normalize_account(owner);
        let ident = normalize_account(identifier);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        if !acc.mailboxes.contains_key(&mailbox_id) {
            return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
        }
        let map = acc.acls.entry(mailbox_id).or_default();
        let current = map.get(&ident).cloned().unwrap_or_else(AclRights::empty);
        let next = current.apply_modifier(rights_spec)?;
        if next.is_empty() {
            map.remove(&ident);
        } else {
            map.insert(ident, next.clone());
        }
        Ok(next)
    }

    async fn delete_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
    ) -> StoreResult<()> {
        let key = normalize_account(owner);
        let ident = normalize_account(identifier);
        let mut guard = self.accounts.write().await;
        let acc = guard
            .get_mut(&key)
            .ok_or(StoreError::AccountNotFound(key))?;
        if !acc.mailboxes.contains_key(&mailbox_id) {
            return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
        }
        if let Some(map) = acc.acls.get_mut(&mailbox_id) {
            map.remove(&ident);
        }
        Ok(())
    }

    async fn my_rights(&self, requester: &str, mailbox_id: MailboxId) -> StoreResult<AclRights> {
        let req = normalize_account(requester);
        let guard = self.accounts.read().await;
        for (owner, acc) in guard.iter() {
            if acc.mailboxes.contains_key(&mailbox_id) {
                if owner == &req {
                    return Ok(AclRights::all());
                }
                let mut effective = AclRights::empty();
                if let Some(map) = acc.acls.get(&mailbox_id) {
                    if let Some(r) = map.get("anyone") {
                        effective = effective.union(r);
                    }
                    if let Some(r) = map.get(&req) {
                        effective = effective.union(r);
                    }
                }
                return Ok(effective);
            }
        }
        Err(StoreError::MailboxNotFound(mailbox_id.to_string()))
    }

    async fn list_shared_mailboxes(&self, requester: &str) -> StoreResult<Vec<Mailbox>> {
        let req = normalize_account(requester);
        let guard = self.accounts.read().await;
        let mut shared = Vec::new();
        for (owner, acc) in guard.iter() {
            if owner == &req {
                continue;
            }
            for (mb_id, mb) in &acc.mailboxes {
                let mut effective = AclRights::empty();
                if let Some(map) = acc.acls.get(mb_id) {
                    if let Some(r) = map.get("anyone") {
                        effective = effective.union(r);
                    }
                    if let Some(r) = map.get(&req) {
                        effective = effective.union(r);
                    }
                }
                if effective.contains(AclRight::Lookup) {
                    shared.push(mb.clone());
                }
            }
        }
        shared.sort_by(|a, b| a.account.cmp(&b.account).then_with(|| a.name.cmp(&b.name)));
        Ok(shared)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::store::blob::{CompressionMode, FsBlobStore};
    use crate::store::mime::{extract_header_fields, extract_mime_part, ParsedMime};

    #[tokio::test]
    async fn mail_store_lifecycle_uid_modseq_quota_and_expunge() {
        let store = InMemoryMailStore::new();
        let mut rx = store.subscribe();
        store
            .ensure_account("alice@example.com", "secret", 500)
            .await
            .unwrap();
        assert!(store
            .authenticate("alice@example.com", "secret")
            .await
            .unwrap());
        assert!(!store
            .authenticate("alice@example.com", "wrong")
            .await
            .unwrap());

        let inbox = store
            .get_mailbox("alice@example.com", "inbox")
            .await
            .unwrap();
        assert_eq!(inbox.name, "INBOX");

        let raw = Bytes::from_static(
            b"From: bob@example.com
To: alice@example.com
Subject: Hello Rust

Body text here.",
        );
        let m1 = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: raw.clone(),
                flags: BTreeSet::from([Flag::Recent]),
                internal_date: None,
            })
            .await
            .unwrap();
        assert_eq!(m1.uid, 1);
        assert_eq!(m1.modseq, 2);

        let ev = rx.try_recv().unwrap();
        assert!(matches!(
            ev,
            StoreEvent::MessageAppended {
                uid: 1,
                exists: 1,
                ..
            }
        ));

        // Enforce quota limit
        let huge = Bytes::from(vec![b'x'; 600]);
        let err = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: huge,
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::QuotaExceeded { .. }));

        // Mark deleted and expunge
        store
            .update_flags(
                "alice@example.com",
                inbox.id,
                &[1],
                FlagUpdate {
                    operation: FlagOperation::Add,
                    flags: BTreeSet::from([Flag::Deleted]),
                },
            )
            .await
            .unwrap();
        let expunged = store.expunge("alice@example.com", inbox.id).await.unwrap();
        assert_eq!(expunged, vec![1]);
        assert_eq!(
            store
                .get_quota("alice@example.com")
                .await
                .unwrap()
                .used_bytes,
            0
        );
    }

    #[tokio::test]
    async fn fs_blob_store_roundtrip_dedup_and_compression() {
        for mode in [
            CompressionMode::None,
            CompressionMode::Gzip,
            CompressionMode::Zstd,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let blobs = FsBlobStore::with_compression(dir.path(), mode)
                .await
                .unwrap();
            let data = Bytes::from(
                "From: a@b
Subject: Compression test

"
                .repeat(40),
            );
            let id1 = blobs.put(data.clone()).await.unwrap();
            let id2 = blobs.put(data.clone()).await.unwrap();
            assert_eq!(id1, id2);
            assert!(blobs.exists(&id1).await.unwrap());
            assert_eq!(blobs.get(&id1).await.unwrap(), data);
            blobs.delete(&id1).await.unwrap();
            assert!(!blobs.exists(&id1).await.unwrap());
        }
    }

    #[test]
    fn mime_parser_envelope_bodystructure_and_parts() {
        let raw = concat!(
            "From: \"Bob Smith\" <bob@example.com>\r\n",
            "To: Alice <alice@example.com>\r\n",
            "Subject: Quarterly Report\r\n",
            "Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n",
            "Message-ID: <msg-1@example.com>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"bnd123\"\r\n",
            "\r\n",
            "--bnd123\r\n",
            "Content-Type: text/plain; charset=\"utf-8\"\r\n",
            "\r\n",
            "Hello Alice, see attached report.\r\n",
            "--bnd123\r\n",
            "Content-Type: application/pdf; name=\"report.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQK\r\n",
            "--bnd123--\r\n"
        );

        let parsed = ParsedMime::parse(raw.as_bytes());
        assert_eq!(parsed.subject, "Quarterly Report");
        assert_eq!(parsed.from.len(), 1);
        assert_eq!(parsed.from[0].mailbox, "bob");
        assert_eq!(parsed.from[0].host, "example.com");
        assert!(parsed
            .text_body
            .as_deref()
            .unwrap()
            .contains("attached report"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].filename.as_deref(),
            Some("report.pdf")
        );

        let env = parsed.imap_envelope();
        assert!(env.contains("\"Quarterly Report\""));
        assert!(env.contains("\"bob\" \"example.com\""));

        let bs = ParsedMime::imap_bodystructure(raw.as_bytes());
        assert!(bs.contains("\"TEXT\" \"PLAIN\""));
        assert!(bs.contains("\"APPLICATION\" \"PDF\""));
        assert!(bs.contains("\"MIXED\""));

        let hdrs = extract_header_fields(raw.as_bytes(), &["Subject".into(), "From".into()], false);
        let hdr_str = String::from_utf8(hdrs).unwrap();
        assert!(hdr_str.contains("Subject: Quarterly Report"));
        assert!(hdr_str.contains("From: \"Bob Smith\""));
        assert!(!hdr_str.contains("Message-ID:"));

        let part1 = extract_mime_part(raw.as_bytes(), "1").unwrap();
        assert!(String::from_utf8_lossy(&part1).contains("Hello Alice"));
    }
}

#[cfg(test)]
mod phase3_store_tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn condstore_unchangedsince_qresync_vanished_and_acl_enforcement() {
        let store = InMemoryMailStore::new();
        store
            .ensure_account("alice@example.com", "pw", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        store
            .ensure_account("bob@example.com", "pw", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let inbox = store
            .get_mailbox("alice@example.com", "INBOX")
            .await
            .unwrap();
        let m1 = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(b"Subject: One\r\n\r\nBody 1"),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();
        let m2 = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(b"Subject: Two\r\n\r\nBody 2"),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();

        // UNCHANGEDSINCE: m1 has modseq 2, m2 has modseq 3.
        let res = store
            .update_flags_unchangedsince(
                "alice@example.com",
                inbox.id,
                &[m1.uid, m2.uid],
                FlagUpdate {
                    operation: FlagOperation::Add,
                    flags: BTreeSet::from([Flag::Seen]),
                },
                m1.modseq,
            )
            .await
            .unwrap();
        assert_eq!(res.updated.len(), 1);
        assert_eq!(res.updated[0].uid, m1.uid);
        assert_eq!(res.modified_uids, vec![m2.uid]);

        // Expunge m1 and verify QRESYNC vanished log.
        let pre_expunge_modseq = store
            .mailbox_status("alice@example.com", inbox.id)
            .await
            .unwrap()
            .highest_modseq;
        store
            .update_flags(
                "alice@example.com",
                inbox.id,
                &[m1.uid],
                FlagUpdate {
                    operation: FlagOperation::Add,
                    flags: BTreeSet::from([Flag::Deleted]),
                },
            )
            .await
            .unwrap();
        let expunged = store.expunge("alice@example.com", inbox.id).await.unwrap();
        assert_eq!(expunged, vec![m1.uid]);
        let vanished = store
            .list_vanished_since("alice@example.com", inbox.id, pre_expunge_modseq)
            .await
            .unwrap();
        assert_eq!(vanished, vec![m1.uid]);

        // Shared folder ACLs (RFC 4314).
        let shared_box = store
            .create_mailbox("alice@example.com", "SharedProject", None)
            .await
            .unwrap();
        assert!(store
            .my_rights("bob@example.com", shared_box.id)
            .await
            .unwrap()
            .is_empty());
        assert!(store
            .list_shared_mailboxes("bob@example.com")
            .await
            .unwrap()
            .is_empty());

        let granted = store
            .set_acl("alice@example.com", shared_box.id, "bob@example.com", "lrs")
            .await
            .unwrap();
        assert_eq!(granted.to_rfc4314_string(), "lrs");
        let bob_rights = store
            .my_rights("bob@example.com", shared_box.id)
            .await
            .unwrap();
        assert!(bob_rights.contains(AclRight::Lookup));
        assert!(bob_rights.contains(AclRight::Read));
        assert!(!bob_rights.contains(AclRight::Insert));
        assert_eq!(
            store
                .list_shared_mailboxes("bob@example.com")
                .await
                .unwrap()
                .len(),
            1
        );

        store
            .delete_acl("alice@example.com", shared_box.id, "bob@example.com")
            .await
            .unwrap();
        assert!(store
            .list_shared_mailboxes("bob@example.com")
            .await
            .unwrap()
            .is_empty());

        // Sieve script rename preserves active flag.
        store
            .put_sieve_script("alice@example.com", "old", "keep;")
            .await
            .unwrap();
        store
            .set_active_sieve_script("alice@example.com", Some("old"))
            .await
            .unwrap();
        store
            .rename_sieve_script("alice@example.com", "old", "new")
            .await
            .unwrap();
        let active = store
            .get_active_sieve_script("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.name, "new");
    }
}

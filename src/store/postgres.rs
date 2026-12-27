use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::store::acl::{AclEntry, AclRight, AclRights};
use crate::store::blob::BlobStore;
use crate::store::error::{StoreError, StoreResult};
use crate::store::events::{EventBus, StoreEvent};
use crate::store::headers::{extract_body_text, parse_headers};
use crate::store::memory::{normalize_account, normalize_mailbox_name};
use crate::store::password::{credential_to_store, is_argon2_phc, verify_password};
use crate::store::store::MailStore;
use crate::store::types::{
    AccountAccess, AppendRequest, ConditionalStoreResult, Flag, FlagOperation, FlagUpdate, Mailbox,
    MailboxId, MailboxStatus, MessageId, MessageMeta, ParsedHeaders, Protocol, QuotaUsage,
    SearchQuery, SieveScriptRecord, SpecialUse, StoredMessage,
};

/// Production PostgreSQL `MailStore` backed by `sqlx::PgPool` and a content-addressed `BlobStore`.
#[derive(Debug, Clone)]
pub struct PgMailStore<B: BlobStore> {
    pool: PgPool,
    blobs: Arc<B>,
    events: EventBus,
}

impl<B: BlobStore> PgMailStore<B> {
    /// Connects to PostgreSQL using `database_url` and pairs it with the given `BlobStore`.
    pub async fn connect(database_url: &str, blobs: B) -> StoreResult<Self> {
        let pool = PgPool::connect(database_url).await?;
        Ok(Self::new(pool, blobs))
    }

    /// Creates a `PgMailStore` from an existing `sqlx::PgPool` and `BlobStore`.
    pub fn new(pool: PgPool, blobs: B) -> Self {
        Self {
            pool,
            blobs: Arc::new(blobs),
            events: EventBus::default(),
        }
    }

    /// Runs embedded SQL migrations from crates/dovecrate-store/migrations.
    pub async fn migrate(&self) -> StoreResult<()> {
        sqlx::raw_sql(include_str!("../../migrations/0001_initial.sql"))
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Database(format!("migration 0001 failed: {e}")))?;
        sqlx::raw_sql(include_str!("../../migrations/0002_acls_and_vanished.sql"))
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Database(format!("migration 0002 failed: {e}")))?;
        sqlx::raw_sql(include_str!("../../migrations/0003_protocol_access.sql"))
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Database(format!("migration 0003 failed: {e}")))?;
        sqlx::raw_sql(include_str!("../../migrations/0004_app_passwords.sql"))
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Database(format!("migration 0004 failed: {e}")))?;
        sqlx::raw_sql(include_str!(
            "../../migrations/0005_special_use_backfill.sql"
        ))
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Database(format!("migration 0005 failed: {e}")))?;
        Ok(())
    }

    /// Returns a reference to the underlying PostgreSQL connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Returns a reference to the underlying blob store.
    pub fn blob_store(&self) -> &B {
        &self.blobs
    }

    /// Primary password OR an active app password (scoped to
    /// `protocol` when given). App-password hashes are provisioned
    /// by mailox into `app_passwords`; SMTP verifies them in mxwire
    /// against the mailox DB, IMAP/POP3/Sieve/JMAP verify here.
    async fn authenticate_inner(
        &self,
        email: &str,
        password: &str,
        protocol: Option<Protocol>,
    ) -> StoreResult<bool> {
        let key = normalize_account(email);
        let row: Option<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT id, password_hash, active FROM accounts WHERE LOWER(email) = $1",
        )
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;
        let Some((account_id, stored, active)) = row else {
            // Unknown account: dummy verify for timing, then fail.
            let candidate = password.to_string();
            let _ = tokio::task::spawn_blocking(move || verify_password("", &candidate)).await;
            return Ok(false);
        };
        if !active {
            let candidate = password.to_string();
            let _ = tokio::task::spawn_blocking(move || verify_password(&stored, &candidate)).await;
            return Ok(false);
        }
        let app_hashes: Vec<(String,)> = match protocol {
            Some(proto) => {
                let names: Vec<String> = proto
                    .app_password_protocols()
                    .iter()
                    .map(|n| (*n).to_string())
                    .collect();
                sqlx::query_as(
                    "SELECT password_hash FROM app_passwords \
                     WHERE account_id = $1 AND active AND protocols && $2::text[] \
                     ORDER BY created_at DESC LIMIT 20",
                )
                .bind(account_id)
                .bind(&names)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT password_hash FROM app_passwords \
                     WHERE account_id = $1 AND active \
                     ORDER BY created_at DESC LIMIT 20",
                )
                .bind(account_id)
                .fetch_all(&self.pool)
                .await?
            }
        };
        // Argon2 verify is CPU-heavy; keep it off the async worker threads.
        let candidate = password.to_string();
        let verified = tokio::task::spawn_blocking(move || {
            verify_password(&stored, &candidate)
                || app_hashes
                    .iter()
                    .any(|(hash,)| verify_password(hash, &candidate))
        })
        .await
        .unwrap_or(false);
        Ok(verified)
    }

    async fn resolve_account_id(&self, account: &str) -> StoreResult<Uuid> {
        let key = normalize_account(account);
        let row: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM accounts WHERE LOWER(email) = $1")
                .bind(&key)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|(id,)| id).ok_or(StoreError::AccountNotFound(key))
    }

    async fn resolve_account_id_tx(
        tx: &mut Transaction<'_, Postgres>,
        account: &str,
    ) -> StoreResult<(Uuid, i64)> {
        let key = normalize_account(account);
        let row: Option<(Uuid, i64)> =
            sqlx::query_as("SELECT id, quota_bytes FROM accounts WHERE LOWER(email) = $1")
                .bind(&key)
                .fetch_optional(&mut **tx)
                .await?;
        row.ok_or(StoreError::AccountNotFound(key))
    }

    async fn load_flags_map(
        &self,
        message_ids: &[Uuid],
    ) -> StoreResult<HashMap<Uuid, BTreeSet<Flag>>> {
        if message_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT message_id, flag FROM message_flags WHERE message_id = ANY($1)")
                .bind(message_ids)
                .fetch_all(&self.pool)
                .await?;

        let mut map: HashMap<Uuid, BTreeSet<Flag>> = HashMap::new();
        for (mid, flag) in rows {
            map.entry(mid).or_default().insert(Flag::parse_imap(&flag));
        }
        Ok(map)
    }
}

fn parse_special_use(raw: Option<&str>) -> Option<SpecialUse> {
    match raw? {
        "inbox" => Some(SpecialUse::Inbox),
        "sent" => Some(SpecialUse::Sent),
        "drafts" => Some(SpecialUse::Drafts),
        "trash" => Some(SpecialUse::Trash),
        "junk" => Some(SpecialUse::Junk),
        "archive" => Some(SpecialUse::Archive),
        _ => None,
    }
}

fn special_use_to_db(su: Option<SpecialUse>) -> Option<&'static str> {
    su.map(SpecialUse::jmap_role)
}

fn row_to_mailbox(account: &str, row: &sqlx::postgres::PgRow) -> StoreResult<Mailbox> {
    let su: Option<String> = row.try_get("special_use")?;
    Ok(Mailbox {
        id: row.try_get("id")?,
        account: account.to_string(),
        name: row.try_get("name")?,
        special_use: parse_special_use(su.as_deref()),
        uid_validity: row.try_get::<i64, _>("uid_validity")? as u32,
        next_uid: row.try_get::<i64, _>("next_uid")? as u32,
        highest_modseq: row.try_get::<i64, _>("highest_modseq")? as u64,
        subscribed: row.try_get("subscribed")?,
        created_at: row.try_get("created_at")?,
    })
}

fn row_to_message_meta(
    account: &str,
    row: &sqlx::postgres::PgRow,
    flags: BTreeSet<Flag>,
) -> StoreResult<MessageMeta> {
    let headers_val: serde_json::Value = row.try_get("headers_json")?;
    let headers: ParsedHeaders = serde_json::from_value(headers_val).unwrap_or_default();
    Ok(MessageMeta {
        id: row.try_get("id")?,
        account: account.to_string(),
        mailbox_id: row.try_get("mailbox_id")?,
        uid: row.try_get::<i64, _>("uid")? as u32,
        modseq: row.try_get::<i64, _>("modseq")? as u64,
        blob_id: row.try_get("blob_sha256")?,
        size: row.try_get::<i64, _>("size_bytes")? as u64,
        internal_date: row.try_get("internal_date")?,
        flags,
        headers,
    })
}

#[async_trait]
impl<B: BlobStore + 'static> MailStore for PgMailStore<B> {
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
        let stored_credential = credential_to_store(password)?;
        let mut tx = self.pool.begin().await?;

        let existing: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id, password_hash FROM accounts WHERE LOWER(email) = $1")
                .bind(&key)
                .fetch_optional(&mut *tx)
                .await?;

        let account_id = if let Some((id, existing_hash)) = existing {
            // Migrate legacy plaintext rows to Argon2id; never overwrite a PHC
            // hash provisioned by mailox (password rotation happens there).
            if !is_argon2_phc(&existing_hash) {
                sqlx::query(
                    "UPDATE accounts SET password_hash = $2, updated_at = NOW() WHERE id = $1",
                )
                .bind(id)
                .bind(&stored_credential)
                .execute(&mut *tx)
                .await?;
            }
            id
        } else {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO accounts (id, email, password_hash, quota_bytes) VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(&key)
            .bind(&stored_credential)
            .bind(quota_bytes as i64)
            .execute(&mut *tx)
            .await?;

            id
        };

        // New and existing accounts alike: backfill any missing
        // canonical special-use mailboxes (tagging a plain mailbox
        // that already carries the canonical name) and make sure a
        // quota_usage row exists with usage recomputed from the
        // messages actually stored.
        for (idx, (name, special_use)) in SpecialUse::DEFAULTS.into_iter().enumerate() {
            let role = special_use.jmap_role();
            sqlx::query(
                "UPDATE mailboxes SET special_use = $3, updated_at = NOW() \
                 WHERE account_id = $1 AND LOWER(name) = LOWER($2) AND special_use IS NULL \
                   AND NOT EXISTS (SELECT 1 FROM mailboxes \
                                   WHERE account_id = $1 AND special_use = $3)",
            )
            .bind(account_id)
            .bind(name)
            .bind(role)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO mailboxes (id, account_id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed) \
                 SELECT $1, $2, $3, $4, $5, 1, 1, TRUE \
                 WHERE NOT EXISTS (SELECT 1 FROM mailboxes \
                                   WHERE account_id = $2 \
                                     AND (special_use = $4 OR LOWER(name) = LOWER($3))) \
                 ON CONFLICT (account_id, name) DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(account_id)
            .bind(name)
            .bind(role)
            .bind(1000_i64 + idx as i64)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO quota_usage (account_id, used_bytes, message_count, updated_at) \
             SELECT $1, COALESCE(SUM(size_bytes), 0), COUNT(*), NOW() \
             FROM messages WHERE account_id = $1 \
             ON CONFLICT (account_id) DO UPDATE \
             SET used_bytes = EXCLUDED.used_bytes, \
                 message_count = EXCLUDED.message_count, \
                 updated_at = NOW()",
        )
        .bind(account_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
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
            // First-login backfill for accounts provisioned directly
            // in the database (e.g. by mailox); idempotent.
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
        let account_id = self.resolve_account_id(email).await?;
        let protocols: Vec<String> = protocols.iter().map(|p| p.to_ascii_lowercase()).collect();
        sqlx::query(
            "INSERT INTO app_passwords (id, account_id, password_hash, protocols, active) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (id) DO UPDATE SET \
                 account_id = EXCLUDED.account_id, \
                 password_hash = EXCLUDED.password_hash, \
                 protocols = EXCLUDED.protocols, \
                 active = EXCLUDED.active, \
                 updated_at = NOW()",
        )
        .bind(id)
        .bind(account_id)
        .bind(password_hash)
        .bind(&protocols)
        .bind(active)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_app_password(&self, id: Uuid) -> StoreResult<()> {
        sqlx::query("DELETE FROM app_passwords WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn protocol_access(&self, email: &str, protocol: Protocol) -> StoreResult<bool> {
        Ok(self.account_access(email).await?.allows(protocol))
    }

    async fn account_access(&self, email: &str) -> StoreResult<AccountAccess> {
        let key = normalize_account(email);
        let row: Option<(bool, bool, bool, bool, bool, bool)> = sqlx::query_as(
            "SELECT active, imap_access, pop3_access, sieve_access, dav_access, jmap_access
             FROM accounts WHERE LOWER(email) = $1",
        )
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;
        let Some((active, imap, pop3, sieve, dav, jmap)) = row else {
            return Err(StoreError::AccountNotFound(key));
        };
        if !active {
            return Ok(AccountAccess {
                imap: false,
                pop3: false,
                sieve: false,
                dav: false,
                jmap: false,
                eas: false,
            });
        }
        Ok(AccountAccess {
            imap,
            pop3,
            sieve,
            dav,
            jmap,
            // No eas_access column yet: ActiveSync follows IMAP access.
            eas: imap,
        })
    }

    async fn set_account_access(&self, email: &str, access: AccountAccess) -> StoreResult<()> {
        let key = normalize_account(email);
        let res = sqlx::query(
            "UPDATE accounts SET imap_access = $2, pop3_access = $3, sieve_access = $4,
                    dav_access = $5, jmap_access = $6, updated_at = NOW()
             WHERE LOWER(email) = $1",
        )
        .bind(&key)
        .bind(access.imap)
        .bind(access.pop3)
        .bind(access.sieve)
        .bind(access.dav)
        .bind(access.jmap)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::AccountNotFound(key));
        }
        Ok(())
    }

    async fn list_accounts(&self) -> StoreResult<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as("SELECT email FROM accounts ORDER BY email ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(|(e,)| e).collect())
    }

    async fn ensure_special_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        // Fast path: all roles present (the common case on login).
        let present: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT special_use) FROM mailboxes \
             WHERE account_id = $1 AND special_use IS NOT NULL",
        )
        .bind(account_id)
        .fetch_one(&self.pool)
        .await?;
        if present < SpecialUse::DEFAULTS.len() as i64 {
            for (idx, (name, special_use)) in SpecialUse::DEFAULTS.into_iter().enumerate() {
                let role = special_use.jmap_role();
                sqlx::query(
                    "UPDATE mailboxes SET special_use = $3, updated_at = NOW() \
                     WHERE account_id = $1 AND LOWER(name) = LOWER($2) AND special_use IS NULL \
                       AND NOT EXISTS (SELECT 1 FROM mailboxes \
                                       WHERE account_id = $1 AND special_use = $3)",
                )
                .bind(account_id)
                .bind(name)
                .bind(role)
                .execute(&self.pool)
                .await?;
                let inserted = sqlx::query(
                    "INSERT INTO mailboxes (id, account_id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed) \
                     SELECT $1, $2, $3, $4, $5, 1, 1, TRUE \
                     WHERE NOT EXISTS (SELECT 1 FROM mailboxes \
                                       WHERE account_id = $2 \
                                         AND (special_use = $4 OR LOWER(name) = LOWER($3))) \
                     ON CONFLICT (account_id, name) DO NOTHING \
                     RETURNING id",
                )
                .bind(Uuid::new_v4())
                .bind(account_id)
                .bind(name)
                .bind(role)
                .bind(1000_i64 + idx as i64)
                .fetch_optional(&self.pool)
                .await?;
                if let Some(row) = inserted {
                    let mailbox_id: Uuid = row.try_get("id")?;
                    self.events.publish(StoreEvent::MailboxChanged {
                        account: key.clone(),
                        mailbox_id,
                    });
                }
            }
        }
        self.list_mailboxes(&key).await
    }

    async fn set_mailbox_special_use(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let account_id = self.resolve_account_id(&key).await?;
        if let Some(su) = special_use {
            let taken: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM mailboxes \
                 WHERE account_id = $1 AND special_use = $2 AND name <> $3",
            )
            .bind(account_id)
            .bind(su.jmap_role())
            .bind(&norm_name)
            .fetch_optional(&self.pool)
            .await?;
            if taken.is_some() {
                return Err(StoreError::InvalidArgument(format!(
                    "special-use role {} is already assigned to another mailbox",
                    su.jmap_role()
                )));
            }
        }
        let updated: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE mailboxes SET special_use = $3, updated_at = NOW() \
             WHERE account_id = $1 AND name = $2 RETURNING id",
        )
        .bind(account_id)
        .bind(&norm_name)
        .bind(special_use_to_db(special_use))
        .fetch_optional(&self.pool)
        .await?;
        let Some((mb_id,)) = updated else {
            return Err(StoreError::MailboxNotFound(norm_name));
        };
        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: mb_id,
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

        let account_id = self.resolve_account_id(&key).await?;
        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM mailboxes WHERE account_id = $1 AND name = $2")
                .bind(account_id)
                .bind(&norm_name)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_some() {
            return Err(StoreError::MailboxAlreadyExists(norm_name));
        }
        if let Some(su) = special_use {
            let taken: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM mailboxes WHERE account_id = $1 AND special_use = $2",
            )
            .bind(account_id)
            .bind(su.jmap_role())
            .fetch_optional(&self.pool)
            .await?;
            if taken.is_some() {
                return Err(StoreError::InvalidArgument(format!(
                    "special-use role {} is already assigned to another mailbox",
                    su.jmap_role()
                )));
            }
        }

        let id = Uuid::new_v4();
        let uid_validity = i64::from((Utc::now().timestamp() as u32).max(1));
        let row = sqlx::query(
            "INSERT INTO mailboxes (id, account_id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed)
             VALUES ($1, $2, $3, $4, $5, 1, 1, TRUE)
             RETURNING id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed, created_at",
        )
        .bind(id)
        .bind(account_id)
        .bind(&norm_name)
        .bind(special_use_to_db(special_use))
        .bind(uid_validity)
        .fetch_one(&self.pool)
        .await?;

        let mb = row_to_mailbox(&key, &row)?;
        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: mb.id,
        });
        Ok(mb)
    }

    async fn delete_mailbox(&self, account: &str, name: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        if norm_name == "INBOX" {
            return Err(StoreError::InvalidArgument("cannot delete INBOX".into()));
        }

        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let row: Option<(Uuid, Option<String>)> = sqlx::query_as(
            "SELECT id, special_use FROM mailboxes WHERE account_id = $1 AND name = $2",
        )
        .bind(account_id)
        .bind(&norm_name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((mb_id, special_use)) = row else {
            return Err(StoreError::MailboxNotFound(norm_name));
        };
        if let Some(role) = special_use {
            return Err(StoreError::InvalidArgument(format!(
                "cannot delete special-use mailbox {norm_name} ({role})"
            )));
        }

        let (removed_bytes, removed_count): (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT, COUNT(*)::BIGINT FROM messages WHERE mailbox_id = $1",
        )
        .bind(mb_id)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM mailboxes WHERE id = $1")
            .bind(mb_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE quota_usage
             SET used_bytes = GREATEST(0, used_bytes - $2),
                 message_count = GREATEST(0, message_count - $3),
                 updated_at = NOW()
             WHERE account_id = $1",
        )
        .bind(account_id)
        .bind(removed_bytes)
        .bind(removed_count)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: mb_id,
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

        let account_id = self.resolve_account_id(&key).await?;
        let current: Option<(Option<String>,)> =
            sqlx::query_as("SELECT special_use FROM mailboxes WHERE account_id = $1 AND name = $2")
                .bind(account_id)
                .bind(&old_norm)
                .fetch_optional(&self.pool)
                .await?;
        match current {
            None => return Err(StoreError::MailboxNotFound(old_norm)),
            Some((Some(role),)) => {
                return Err(StoreError::InvalidArgument(format!(
                    "cannot rename special-use mailbox {old_norm} ({role})"
                )));
            }
            Some((None,)) => {}
        }
        let conflict: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM mailboxes WHERE account_id = $1 AND name = $2")
                .bind(account_id)
                .bind(&new_norm)
                .fetch_optional(&self.pool)
                .await?;
        if conflict.is_some() {
            return Err(StoreError::MailboxAlreadyExists(new_norm));
        }

        let updated: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE mailboxes SET name = $3, updated_at = NOW()
             WHERE account_id = $1 AND name = $2
             RETURNING id",
        )
        .bind(account_id)
        .bind(&old_norm)
        .bind(&new_norm)
        .fetch_optional(&self.pool)
        .await?;
        let Some((mb_id,)) = updated else {
            return Err(StoreError::MailboxNotFound(old_norm));
        };

        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: mb_id,
        });
        Ok(())
    }

    async fn get_mailbox(&self, account: &str, name: &str) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let account_id = self.resolve_account_id(&key).await?;
        let row = sqlx::query(
            "SELECT id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed, created_at
             FROM mailboxes WHERE account_id = $1 AND name = $2",
        )
        .bind(account_id)
        .bind(&norm_name)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::MailboxNotFound(norm_name))?;
        row_to_mailbox(&key, &row)
    }

    async fn get_mailbox_by_id(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        let row = sqlx::query(
            "SELECT id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed, created_at
             FROM mailboxes WHERE account_id = $1 AND id = $2",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        row_to_mailbox(&key, &row)
    }

    async fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        let rows = sqlx::query(
            "SELECT id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed, created_at
             FROM mailboxes WHERE account_id = $1 ORDER BY name ASC",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| row_to_mailbox(&key, r)).collect()
    }

    async fn set_subscribed(&self, account: &str, name: &str, subscribed: bool) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let account_id = self.resolve_account_id(&key).await?;
        let updated: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE mailboxes SET subscribed = $3, updated_at = NOW()
             WHERE account_id = $1 AND name = $2
             RETURNING id",
        )
        .bind(account_id)
        .bind(&norm_name)
        .bind(subscribed)
        .fetch_optional(&self.pool)
        .await?;
        let Some((mb_id,)) = updated else {
            return Err(StoreError::MailboxNotFound(norm_name));
        };
        self.events.publish(StoreEvent::MailboxChanged {
            account: key,
            mailbox_id: mb_id,
        });
        Ok(())
    }

    async fn mailbox_status(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<MailboxStatus> {
        let mb = self.get_mailbox_by_id(account, mailbox_id).await?;
        let (messages, recent, unseen): (i64, i64, i64) = sqlx::query_as(
            "SELECT
                COUNT(*)::BIGINT,
                COUNT(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM message_flags mf WHERE mf.message_id = m.id AND mf.flag = '\\Recent'
                ))::BIGINT,
                COUNT(*) FILTER (WHERE NOT EXISTS (
                    SELECT 1 FROM message_flags mf WHERE mf.message_id = m.id AND mf.flag = '\\Seen'
                ))::BIGINT
             FROM messages m
             WHERE m.mailbox_id = $1",
        )
        .bind(mailbox_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(MailboxStatus {
            messages: messages as u32,
            recent: recent as u32,
            unseen: unseen as u32,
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
        let headers_json = serde_json::to_value(&headers)
            .map_err(|e| StoreError::InvalidArgument(e.to_string()))?;
        // Quota pre-check so a rejected append does not orphan a blob;
        // the authoritative check repeats inside the transaction below.
        let quota = self.get_quota(&key).await?;
        if quota.used_bytes.saturating_add(size) > quota.limit_bytes {
            return Err(StoreError::QuotaExceeded {
                used: quota.used_bytes,
                requested: size,
                limit: quota.limit_bytes,
            });
        }
        let blob_id = self.blobs.put(req.raw).await?;
        let internal_date = req.internal_date.unwrap_or_else(Utc::now);

        let mut tx = self.pool.begin().await?;
        let (account_id, quota_limit) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        // Lock quota_usage row for consistent quota enforcement.
        let used_bytes: i64 = sqlx::query_scalar(
            "SELECT used_bytes FROM quota_usage WHERE account_id = $1 FOR UPDATE",
        )
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(0);

        if (used_bytes.max(0) as u64).saturating_add(size) > (quota_limit.max(0) as u64) {
            return Err(StoreError::QuotaExceeded {
                used: used_bytes.max(0) as u64,
                requested: size,
                limit: quota_limit.max(0) as u64,
            });
        }

        // Lock mailbox row for transactional UID & MODSEQ allocation.
        let mb_row: Option<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT id, next_uid, highest_modseq FROM mailboxes
             WHERE account_id = $1 AND name = $2
             FOR UPDATE",
        )
        .bind(account_id)
        .bind(&mb_name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((mailbox_id, next_uid, highest_modseq)) = mb_row else {
            return Err(StoreError::MailboxNotFound(mb_name));
        };

        let uid = next_uid as u32;
        let new_modseq = (highest_modseq + 1) as u64;

        sqlx::query(
            "INSERT INTO blobs (sha256, size_bytes, storage_backend, ref_count)
             VALUES ($1, $2, 'fs', 1)
             ON CONFLICT (sha256) DO UPDATE SET ref_count = blobs.ref_count + 1",
        )
        .bind(&blob_id)
        .bind(size as i64)
        .execute(&mut *tx)
        .await?;

        let msg_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO messages
                (id, account_id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, rfc_message_id, subject, sender, recipients, headers_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(msg_id)
        .bind(account_id)
        .bind(mailbox_id)
        .bind(i64::from(uid))
        .bind(new_modseq as i64)
        .bind(&blob_id)
        .bind(size as i64)
        .bind(internal_date)
        .bind(&headers.message_id)
        .bind(&headers.subject)
        .bind(&headers.from)
        .bind(&headers.to)
        .bind(&headers_json)
        .execute(&mut *tx)
        .await?;

        for flag in &req.flags {
            sqlx::query(
                "INSERT INTO message_flags (message_id, flag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(msg_id)
            .bind(flag.as_imap_str())
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE mailboxes SET next_uid = next_uid + 1, highest_modseq = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(mailbox_id)
        .bind(new_modseq as i64)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO quota_usage (account_id, used_bytes, message_count, updated_at)
             VALUES ($1, $2, 1, NOW())
             ON CONFLICT (account_id) DO UPDATE
             SET used_bytes = quota_usage.used_bytes + EXCLUDED.used_bytes,
                 message_count = quota_usage.message_count + 1,
                 updated_at = NOW()",
        )
        .bind(account_id)
        .bind(size as i64)
        .execute(&mut *tx)
        .await?;

        let exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM messages WHERE mailbox_id = $1")
                .bind(mailbox_id)
                .fetch_one(&mut *tx)
                .await?;

        tx.commit().await?;

        let meta = MessageMeta {
            id: msg_id,
            account: key.clone(),
            mailbox_id,
            uid,
            modseq: new_modseq,
            blob_id,
            size,
            internal_date,
            flags: req.flags,
            headers,
        };

        self.events.publish(StoreEvent::MessageAppended {
            account: key,
            mailbox_id,
            uid,
            modseq: new_modseq,
            exists: exists as u32,
        });

        Ok(meta)
    }

    async fn list_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        let rows = sqlx::query(
            "SELECT id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, headers_json
             FROM messages
             WHERE account_id = $1 AND mailbox_id = $2
             ORDER BY uid ASC",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows
            .iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();
        let mut flags_map = self.load_flags_map(&ids).await?;

        rows.iter()
            .map(|r| {
                let id: Uuid = r.try_get("id")?;
                let flags = flags_map.remove(&id).unwrap_or_default();
                row_to_message_meta(&key, r, flags)
            })
            .collect()
    }

    async fn list_messages_since_modseq(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        let rows = sqlx::query(
            "SELECT id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, headers_json
             FROM messages
             WHERE account_id = $1 AND mailbox_id = $2 AND modseq > $3
             ORDER BY uid ASC",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .bind(since_modseq as i64)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows
            .iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();
        let mut flags_map = self.load_flags_map(&ids).await?;

        rows.iter()
            .map(|r| {
                let id: Uuid = r.try_get("id")?;
                let flags = flags_map.remove(&id).unwrap_or_default();
                row_to_message_meta(&key, r, flags)
            })
            .collect()
    }

    async fn get_message_meta(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<MessageMeta> {
        let key = normalize_account(account);
        let account_id = self.resolve_account_id(&key).await?;
        let row = sqlx::query(
            "SELECT id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, headers_json
             FROM messages
             WHERE account_id = $1 AND mailbox_id = $2 AND uid = $3",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .bind(i64::from(uid))
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::MessageNotFound(uid))?;

        let id: Uuid = row.try_get("id")?;
        let mut flags_map = self.load_flags_map(&[id]).await?;
        row_to_message_meta(&key, &row, flags_map.remove(&id).unwrap_or_default())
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
        let account_id = self.resolve_account_id(&key).await?;
        let row = sqlx::query(
            "SELECT id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, headers_json
             FROM messages
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account_id)
        .bind(message_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::MessageIdNotFound(message_id.to_string()))?;

        let mut flags_map = self.load_flags_map(&[message_id]).await?;
        let meta = row_to_message_meta(
            &key,
            &row,
            flags_map.remove(&message_id).unwrap_or_default(),
        )?;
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
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let key = normalize_account(account);
        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let mut highest_modseq: i64 = sqlx::query_scalar(
            "SELECT highest_modseq FROM mailboxes WHERE id = $1 AND account_id = $2 FOR UPDATE",
        )
        .bind(mailbox_id)
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let uid_i64s: Vec<i64> = uids.iter().map(|&u| i64::from(u)).collect();
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT id, uid FROM messages WHERE account_id = $1 AND mailbox_id = $2 AND uid = ANY($3) ORDER BY uid ASC",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .bind(&uid_i64s)
        .fetch_all(&mut *tx)
        .await?;

        let mut changed_uids = Vec::new();
        for (msg_id, uid) in &rows {
            match update.operation {
                FlagOperation::Set => {
                    sqlx::query("DELETE FROM message_flags WHERE message_id = $1")
                        .bind(msg_id)
                        .execute(&mut *tx)
                        .await?;
                    for f in &update.flags {
                        sqlx::query(
                            "INSERT INTO message_flags (message_id, flag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        )
                        .bind(msg_id)
                        .bind(f.as_imap_str())
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                FlagOperation::Add => {
                    for f in &update.flags {
                        sqlx::query(
                            "INSERT INTO message_flags (message_id, flag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        )
                        .bind(msg_id)
                        .bind(f.as_imap_str())
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                FlagOperation::Remove => {
                    let remove_list: Vec<&str> =
                        update.flags.iter().map(Flag::as_imap_str).collect();
                    sqlx::query(
                        "DELETE FROM message_flags WHERE message_id = $1 AND flag = ANY($2)",
                    )
                    .bind(msg_id)
                    .bind(&remove_list)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            highest_modseq += 1;
            sqlx::query("UPDATE messages SET modseq = $2 WHERE id = $1")
                .bind(msg_id)
                .bind(highest_modseq)
                .execute(&mut *tx)
                .await?;
            changed_uids.push(*uid as u32);
        }

        if !changed_uids.is_empty() {
            sqlx::query(
                "UPDATE mailboxes SET highest_modseq = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(mailbox_id)
            .bind(highest_modseq)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        if !changed_uids.is_empty() {
            self.events.publish(StoreEvent::FlagsChanged {
                account: key.clone(),
                mailbox_id,
                uids: changed_uids.clone(),
                highest_modseq: highest_modseq as u64,
            });
        }

        let mut out = Vec::with_capacity(changed_uids.len());
        for uid in changed_uids {
            out.push(self.get_message_meta(&key, mailbox_id, uid).await?);
        }
        Ok(out)
    }

    async fn copy_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let key = normalize_account(account);
        let dest_name = normalize_mailbox_name(dest_mailbox);

        let mut tx = self.pool.begin().await?;
        let (account_id, quota_limit) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let dest_row: Option<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT id, next_uid, highest_modseq FROM mailboxes WHERE account_id = $1 AND name = $2 FOR UPDATE",
        )
        .bind(account_id)
        .bind(&dest_name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((dest_id, mut next_uid, mut highest_modseq)) = dest_row else {
            return Err(StoreError::MailboxNotFound(dest_name));
        };

        let uid_i64s: Vec<i64> = uids.iter().map(|&u| i64::from(u)).collect();
        let src_rows = sqlx::query(
            "SELECT id, blob_sha256, size_bytes, internal_date, rfc_message_id, subject, sender, recipients, headers_json
             FROM messages
             WHERE account_id = $1 AND mailbox_id = $2 AND uid = ANY($3)
             ORDER BY uid ASC",
        )
        .bind(account_id)
        .bind(src_mailbox_id)
        .bind(&uid_i64s)
        .fetch_all(&mut *tx)
        .await?;

        let added_bytes: i64 = src_rows
            .iter()
            .map(|r| r.try_get::<i64, _>("size_bytes").unwrap_or(0))
            .sum();
        let used_bytes: i64 = sqlx::query_scalar(
            "SELECT used_bytes FROM quota_usage WHERE account_id = $1 FOR UPDATE",
        )
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(0);

        if (used_bytes.max(0) as u64).saturating_add(added_bytes.max(0) as u64)
            > (quota_limit.max(0) as u64)
        {
            return Err(StoreError::QuotaExceeded {
                used: used_bytes.max(0) as u64,
                requested: added_bytes.max(0) as u64,
                limit: quota_limit.max(0) as u64,
            });
        }

        let mut new_uids = Vec::with_capacity(src_rows.len());
        for row in &src_rows {
            let old_id: Uuid = row.try_get("id")?;
            let new_id = Uuid::new_v4();
            let uid = next_uid;
            next_uid += 1;
            highest_modseq += 1;

            let blob_sha256: String = row.try_get("blob_sha256")?;
            let size_bytes: i64 = row.try_get("size_bytes")?;
            let internal_date: DateTime<Utc> = row.try_get("internal_date")?;
            let rfc_message_id: Option<String> = row.try_get("rfc_message_id")?;
            let subject: String = row.try_get("subject")?;
            let sender: String = row.try_get("sender")?;
            let recipients: Vec<String> = row.try_get("recipients")?;
            let headers_json: serde_json::Value = row.try_get("headers_json")?;

            sqlx::query("UPDATE blobs SET ref_count = ref_count + 1 WHERE sha256 = $1")
                .bind(&blob_sha256)
                .execute(&mut *tx)
                .await?;

            sqlx::query(
                "INSERT INTO messages
                    (id, account_id, mailbox_id, uid, modseq, blob_sha256, size_bytes, internal_date, rfc_message_id, subject, sender, recipients, headers_json)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            )
            .bind(new_id)
            .bind(account_id)
            .bind(dest_id)
            .bind(uid)
            .bind(highest_modseq)
            .bind(&blob_sha256)
            .bind(size_bytes)
            .bind(internal_date)
            .bind(&rfc_message_id)
            .bind(&subject)
            .bind(&sender)
            .bind(&recipients)
            .bind(&headers_json)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO message_flags (message_id, flag)
                 SELECT $2, flag FROM message_flags WHERE message_id = $1",
            )
            .bind(old_id)
            .bind(new_id)
            .execute(&mut *tx)
            .await?;

            new_uids.push(uid as u32);
        }

        if !new_uids.is_empty() {
            sqlx::query(
                "UPDATE mailboxes SET next_uid = $2, highest_modseq = $3, updated_at = NOW() WHERE id = $1",
            )
            .bind(dest_id)
            .bind(next_uid)
            .bind(highest_modseq)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE quota_usage SET used_bytes = used_bytes + $2, message_count = message_count + $3, updated_at = NOW() WHERE account_id = $1",
            )
            .bind(account_id)
            .bind(added_bytes)
            .bind(new_uids.len() as i64)
            .execute(&mut *tx)
            .await?;
        }

        let dest_exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM messages WHERE mailbox_id = $1")
                .bind(dest_id)
                .fetch_one(&mut *tx)
                .await?;

        tx.commit().await?;

        if let Some(&last_uid) = new_uids.last() {
            self.events.publish(StoreEvent::MessageAppended {
                account: key,
                mailbox_id: dest_id,
                uid: last_uid,
                modseq: highest_modseq as u64,
                exists: dest_exists as u32,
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
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let key = normalize_account(account);
        let dest_name = normalize_mailbox_name(dest_mailbox);

        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let dest_row: Option<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT id, next_uid, highest_modseq FROM mailboxes WHERE account_id = $1 AND name = $2 FOR UPDATE",
        )
        .bind(account_id)
        .bind(&dest_name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((dest_id, mut next_uid, mut dest_modseq)) = dest_row else {
            return Err(StoreError::MailboxNotFound(dest_name));
        };

        let mut src_modseq: i64 = sqlx::query_scalar(
            "SELECT highest_modseq FROM mailboxes WHERE id = $1 AND account_id = $2 FOR UPDATE",
        )
        .bind(src_mailbox_id)
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::MailboxNotFound(src_mailbox_id.to_string()))?;

        let uid_i64s: Vec<i64> = uids.iter().map(|&u| i64::from(u)).collect();
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT id, uid FROM messages WHERE account_id = $1 AND mailbox_id = $2 AND uid = ANY($3) ORDER BY uid ASC",
        )
        .bind(account_id)
        .bind(src_mailbox_id)
        .bind(&uid_i64s)
        .fetch_all(&mut *tx)
        .await?;

        let mut new_uids = Vec::with_capacity(rows.len());
        let mut removed_uids = Vec::with_capacity(rows.len());
        for (msg_id, old_uid) in rows {
            let uid = next_uid;
            next_uid += 1;
            dest_modseq += 1;
            sqlx::query("UPDATE messages SET mailbox_id = $2, uid = $3, modseq = $4 WHERE id = $1")
                .bind(msg_id)
                .bind(dest_id)
                .bind(uid)
                .bind(dest_modseq)
                .execute(&mut *tx)
                .await?;
            new_uids.push(uid as u32);
            removed_uids.push(old_uid as u32);
        }

        if !new_uids.is_empty() {
            src_modseq += 1;
            sqlx::query(
                "UPDATE mailboxes SET highest_modseq = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(src_mailbox_id)
            .bind(src_modseq)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE mailboxes SET next_uid = $2, highest_modseq = $3, updated_at = NOW() WHERE id = $1",
            )
            .bind(dest_id)
            .bind(next_uid)
            .bind(dest_modseq)
            .execute(&mut *tx)
            .await?;
        }

        let dest_exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM messages WHERE mailbox_id = $1")
                .bind(dest_id)
                .fetch_one(&mut *tx)
                .await?;

        tx.commit().await?;

        if !removed_uids.is_empty() {
            self.events.publish(StoreEvent::MessagesExpunged {
                account: key.clone(),
                mailbox_id: src_mailbox_id,
                uids: removed_uids,
                highest_modseq: src_modseq as u64,
            });
        }
        if let Some(&last_uid) = new_uids.last() {
            self.events.publish(StoreEvent::MessageAppended {
                account: key,
                mailbox_id: dest_id,
                uid: last_uid,
                modseq: dest_modseq as u64,
                exists: dest_exists as u32,
            });
        }

        Ok(new_uids)
    }

    async fn expunge(&self, account: &str, mailbox_id: MailboxId) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let mut highest_modseq: i64 = sqlx::query_scalar(
            "SELECT highest_modseq FROM mailboxes WHERE id = $1 AND account_id = $2 FOR UPDATE",
        )
        .bind(mailbox_id)
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT m.id, m.uid, m.size_bytes
             FROM messages m
             INNER JOIN message_flags mf ON mf.message_id = m.id AND mf.flag = '\\Deleted'
             WHERE m.account_id = $1 AND m.mailbox_id = $2
             ORDER BY m.uid ASC",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let ids: Vec<Uuid> = rows.iter().map(|(id, _, _)| *id).collect();
        let uids: Vec<u32> = rows.iter().map(|(_, uid, _)| *uid as u32).collect();
        let removed_bytes: i64 = rows.iter().map(|(_, _, sz)| *sz).sum();

        sqlx::query("DELETE FROM messages WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;

        highest_modseq += 1;
        for &uid in &uids {
            sqlx::query(
                "INSERT INTO vanished_messages (mailbox_id, uid, expunge_modseq)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (mailbox_id, uid) DO UPDATE SET expunge_modseq = EXCLUDED.expunge_modseq",
            )
            .bind(mailbox_id)
            .bind(i64::from(uid))
            .bind(highest_modseq)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE mailboxes SET highest_modseq = $2, updated_at = NOW() WHERE id = $1")
            .bind(mailbox_id)
            .bind(highest_modseq)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE quota_usage
             SET used_bytes = GREATEST(0, used_bytes - $2),
                 message_count = GREATEST(0, message_count - $3),
                 updated_at = NOW()
             WHERE account_id = $1",
        )
        .bind(account_id)
        .bind(removed_bytes)
        .bind(ids.len() as i64)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.events.publish(StoreEvent::MessagesExpunged {
            account: key,
            mailbox_id,
            uids: uids.clone(),
            highest_modseq: highest_modseq as u64,
        });
        Ok(uids)
    }

    async fn expunge_uids(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        target_uids: &[u32],
    ) -> StoreResult<Vec<u32>> {
        if target_uids.is_empty() {
            return Ok(Vec::new());
        }
        let key = normalize_account(account);
        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, &key).await?;

        let mut highest_modseq: i64 = sqlx::query_scalar(
            "SELECT highest_modseq FROM mailboxes WHERE id = $1 AND account_id = $2 FOR UPDATE",
        )
        .bind(mailbox_id)
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let uid_i64s: Vec<i64> = target_uids.iter().map(|&u| i64::from(u)).collect();
        let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT m.id, m.uid, m.size_bytes
             FROM messages m
             INNER JOIN message_flags mf ON mf.message_id = m.id AND mf.flag = '\\Deleted'
             WHERE m.account_id = $1 AND m.mailbox_id = $2 AND m.uid = ANY($3)
             ORDER BY m.uid ASC",
        )
        .bind(account_id)
        .bind(mailbox_id)
        .bind(&uid_i64s)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let ids: Vec<Uuid> = rows.iter().map(|(id, _, _)| *id).collect();
        let uids: Vec<u32> = rows.iter().map(|(_, uid, _)| *uid as u32).collect();
        let removed_bytes: i64 = rows.iter().map(|(_, _, sz)| *sz).sum();

        sqlx::query("DELETE FROM messages WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;

        highest_modseq += 1;
        sqlx::query("UPDATE mailboxes SET highest_modseq = $2, updated_at = NOW() WHERE id = $1")
            .bind(mailbox_id)
            .bind(highest_modseq)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE quota_usage
             SET used_bytes = GREATEST(0, used_bytes - $2),
                 message_count = GREATEST(0, message_count - $3),
                 updated_at = NOW()
             WHERE account_id = $1",
        )
        .bind(account_id)
        .bind(removed_bytes)
        .bind(ids.len() as i64)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.events.publish(StoreEvent::MessagesExpunged {
            account: key,
            mailbox_id,
            uids: uids.clone(),
            highest_modseq: highest_modseq as u64,
        });
        Ok(uids)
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
                    let raw_lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                    if !raw_lower.contains(&needle.to_ascii_lowercase()) {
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
        // Usage is computed from the messages actually stored, not
        // the quota_usage enforcement cache, so IMAP GETQUOTA / JMAP
        // Quota/get can never drift from reality (and accounts with
        // no cache row still report their real usage).
        let row: Option<(i64, i64, i64)> = sqlx::query_as(
            "SELECT a.quota_bytes, \
                    COALESCE(SUM(m.size_bytes), 0)::BIGINT, \
                    COUNT(m.id)::BIGINT \
             FROM accounts a \
             LEFT JOIN messages m ON m.account_id = a.id \
             WHERE LOWER(a.email) = $1 \
             GROUP BY a.id, a.quota_bytes",
        )
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;
        let Some((limit, used, count)) = row else {
            return Err(StoreError::AccountNotFound(key));
        };
        Ok(QuotaUsage {
            used_bytes: used.max(0) as u64,
            limit_bytes: limit.max(0) as u64,
            message_count: count.max(0) as u64,
        })
    }

    async fn set_quota(&self, account: &str, limit_bytes: u64) -> StoreResult<()> {
        let key = normalize_account(account);
        let res = sqlx::query(
            "UPDATE accounts SET quota_bytes = $2, updated_at = NOW() WHERE LOWER(email) = $1",
        )
        .bind(&key)
        .bind(limit_bytes as i64)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::AccountNotFound(key));
        }
        Ok(())
    }

    async fn get_active_sieve_script(
        &self,
        account: &str,
    ) -> StoreResult<Option<SieveScriptRecord>> {
        let account_id = self.resolve_account_id(account).await?;
        let row: Option<(String, String, bool, DateTime<Utc>)> = sqlx::query_as(
            "SELECT name, source, is_active, updated_at FROM sieve_scripts WHERE account_id = $1 AND is_active = TRUE",
        )
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(name, source, active, updated_at)| SieveScriptRecord {
                name,
                source,
                active,
                updated_at,
            }),
        )
    }

    async fn put_sieve_script(&self, account: &str, name: &str, source: &str) -> StoreResult<()> {
        let account_id = self.resolve_account_id(account).await?;
        sqlx::query(
            "INSERT INTO sieve_scripts (id, account_id, name, source, is_active, updated_at)
             VALUES ($1, $2, $3, $4, FALSE, NOW())
             ON CONFLICT (account_id, name) DO UPDATE
             SET source = EXCLUDED.source, updated_at = NOW()",
        )
        .bind(Uuid::new_v4())
        .bind(account_id)
        .bind(name)
        .bind(source)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_sieve_scripts(&self, account: &str) -> StoreResult<Vec<SieveScriptRecord>> {
        let account_id = self.resolve_account_id(account).await?;
        let rows: Vec<(String, String, bool, DateTime<Utc>)> = sqlx::query_as(
            "SELECT name, source, is_active, updated_at FROM sieve_scripts WHERE account_id = $1 ORDER BY name ASC",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, source, active, updated_at)| SieveScriptRecord {
                name,
                source,
                active,
                updated_at,
            })
            .collect())
    }

    async fn set_active_sieve_script(&self, account: &str, name: Option<&str>) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let (account_id, _) = Self::resolve_account_id_tx(&mut tx, account).await?;

        if let Some(target) = name {
            let exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM sieve_scripts WHERE account_id = $1 AND name = $2")
                    .bind(account_id)
                    .bind(target)
                    .fetch_optional(&mut *tx)
                    .await?;
            if exists.is_none() {
                return Err(StoreError::ScriptNotFound(target.to_string()));
            }
        }

        sqlx::query("UPDATE sieve_scripts SET is_active = FALSE WHERE account_id = $1")
            .bind(account_id)
            .execute(&mut *tx)
            .await?;

        if let Some(target) = name {
            sqlx::query(
                "UPDATE sieve_scripts SET is_active = TRUE, updated_at = NOW() WHERE account_id = $1 AND name = $2",
            )
            .bind(account_id)
            .bind(target)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn delete_sieve_script(&self, account: &str, name: &str) -> StoreResult<()> {
        let account_id = self.resolve_account_id(account).await?;
        let res = sqlx::query("DELETE FROM sieve_scripts WHERE account_id = $1 AND name = $2")
            .bind(account_id)
            .bind(name)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::ScriptNotFound(name.to_string()));
        }
        Ok(())
    }

    async fn rename_sieve_script(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()> {
        let account_id = self.resolve_account_id(account).await?;
        if old_name == new_name {
            let exists: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM sieve_scripts WHERE account_id = $1 AND name = $2",
            )
            .bind(account_id)
            .bind(old_name)
            .fetch_optional(&self.pool)
            .await?;
            return exists
                .map(|_| ())
                .ok_or_else(|| StoreError::ScriptNotFound(old_name.to_string()));
        }
        let target_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM sieve_scripts WHERE account_id = $1 AND name = $2")
                .bind(account_id)
                .bind(new_name)
                .fetch_optional(&self.pool)
                .await?;
        if target_exists.is_some() {
            return Err(StoreError::ScriptAlreadyExists(new_name.to_string()));
        }
        let res = sqlx::query(
            "UPDATE sieve_scripts SET name = $3, updated_at = NOW() WHERE account_id = $1 AND name = $2",
        )
        .bind(account_id)
        .bind(old_name)
        .bind(new_name)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::ScriptNotFound(old_name.to_string()));
        }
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
        if uids.is_empty() {
            return Ok(ConditionalStoreResult::default());
        }
        let existing = self.list_messages(account, mailbox_id).await?;
        let mut eligible = Vec::new();
        let mut modified_uids = Vec::new();
        for &uid in uids {
            if let Some(m) = existing.iter().find(|m| m.uid == uid) {
                if m.modseq > unchanged_since {
                    modified_uids.push(uid);
                } else {
                    eligible.push(uid);
                }
            }
        }
        let updated = if eligible.is_empty() {
            Vec::new()
        } else {
            self.update_flags(account, mailbox_id, &eligible, update)
                .await?
        };
        Ok(ConditionalStoreResult {
            updated,
            modified_uids,
        })
    }

    async fn list_vanished_since(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<u32>> {
        let _ = self.get_mailbox_by_id(account, mailbox_id).await?;
        let rows: Vec<i64> = sqlx::query_scalar(
            "SELECT uid FROM vanished_messages WHERE mailbox_id = $1 AND expunge_modseq > $2 ORDER BY uid ASC",
        )
        .bind(mailbox_id)
        .bind(since_modseq as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|u| u as u32).collect())
    }

    async fn get_acl(&self, owner: &str, mailbox_id: MailboxId) -> StoreResult<Vec<AclEntry>> {
        let _ = self.get_mailbox_by_id(owner, mailbox_id).await?;
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT identifier, rights FROM mailbox_acls WHERE mailbox_id = $1 ORDER BY identifier ASC",
        )
        .bind(mailbox_id)
        .fetch_all(&self.pool)
        .await?;
        let owner_norm = normalize_account(owner);
        let mut out = vec![AclEntry {
            identifier: owner_norm.clone(),
            rights: AclRights::all(),
        }];
        for (ident, rights_str) in rows {
            if ident != owner_norm {
                out.push(AclEntry {
                    identifier: ident,
                    rights: AclRights::parse_chars(&rights_str)?,
                });
            }
        }
        Ok(out)
    }

    async fn set_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
        rights_spec: &str,
    ) -> StoreResult<AclRights> {
        let _ = self.get_mailbox_by_id(owner, mailbox_id).await?;
        let ident = normalize_account(identifier);
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT rights FROM mailbox_acls WHERE mailbox_id = $1 AND identifier = $2",
        )
        .bind(mailbox_id)
        .bind(&ident)
        .fetch_optional(&self.pool)
        .await?;
        let current = match existing {
            Some(s) => AclRights::parse_chars(&s)?,
            None => AclRights::empty(),
        };
        let next = current.apply_modifier(rights_spec)?;
        if next.is_empty() {
            sqlx::query("DELETE FROM mailbox_acls WHERE mailbox_id = $1 AND identifier = $2")
                .bind(mailbox_id)
                .bind(&ident)
                .execute(&self.pool)
                .await?;
        } else {
            sqlx::query(
                "INSERT INTO mailbox_acls (mailbox_id, identifier, rights, updated_at)
                 VALUES ($1, $2, $3, NOW())
                 ON CONFLICT (mailbox_id, identifier) DO UPDATE
                 SET rights = EXCLUDED.rights, updated_at = NOW()",
            )
            .bind(mailbox_id)
            .bind(&ident)
            .bind(next.to_rfc4314_string())
            .execute(&self.pool)
            .await?;
        }
        Ok(next)
    }

    async fn delete_acl(
        &self,
        owner: &str,
        mailbox_id: MailboxId,
        identifier: &str,
    ) -> StoreResult<()> {
        let _ = self.get_mailbox_by_id(owner, mailbox_id).await?;
        let ident = normalize_account(identifier);
        sqlx::query("DELETE FROM mailbox_acls WHERE mailbox_id = $1 AND identifier = $2")
            .bind(mailbox_id)
            .bind(&ident)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn my_rights(&self, requester: &str, mailbox_id: MailboxId) -> StoreResult<AclRights> {
        let req = normalize_account(requester);
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT LOWER(a.email) FROM mailboxes m JOIN accounts a ON a.id = m.account_id WHERE m.id = $1",
        )
        .bind(mailbox_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(owner) = owner else {
            return Err(StoreError::MailboxNotFound(mailbox_id.to_string()));
        };
        if owner == req {
            return Ok(AclRights::all());
        }
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT rights FROM mailbox_acls WHERE mailbox_id = $1 AND LOWER(identifier) IN ($2, 'anyone')",
        )
        .bind(mailbox_id)
        .bind(&req)
        .fetch_all(&self.pool)
        .await?;
        let mut effective = AclRights::empty();
        for r in rows {
            effective = effective.union(&AclRights::parse_chars(&r)?);
        }
        Ok(effective)
    }

    async fn list_shared_mailboxes(&self, requester: &str) -> StoreResult<Vec<Mailbox>> {
        let req = normalize_account(requester);
        let rows = sqlx::query(
            "SELECT DISTINCT m.id, LOWER(a.email) AS owner_email, m.name, m.special_use,
                    m.uid_validity, m.next_uid, m.highest_modseq, m.subscribed, m.created_at, acl.rights
             FROM mailboxes m
             JOIN accounts a ON a.id = m.account_id
             JOIN mailbox_acls acl ON acl.mailbox_id = m.id
             WHERE LOWER(a.email) <> $1 AND LOWER(acl.identifier) IN ($1, 'anyone')
             ORDER BY owner_email ASC, m.name ASC",
        )
        .bind(&req)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::new();
        for row in rows {
            let rights_str: String = row.try_get("rights")?;
            if AclRights::parse_chars(&rights_str)?.contains(AclRight::Lookup) {
                let owner_email: String = row.try_get("owner_email")?;
                out.push(row_to_mailbox(&owner_email, &row)?);
            }
        }
        Ok(out)
    }
}

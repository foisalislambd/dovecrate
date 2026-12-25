-- Phase 4 migration: per-protocol access toggles (Mailcow imap_access etc.).
-- password_hash holds an Argon2id PHC string; legacy plaintext rows are
-- re-hashed by ensure_account at startup and never verify until then.

ALTER TABLE accounts ADD COLUMN IF NOT EXISTS imap_access  BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS pop3_access  BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS sieve_access BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS dav_access   BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS jmap_access  BOOLEAN NOT NULL DEFAULT TRUE;

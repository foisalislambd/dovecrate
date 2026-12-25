-- App passwords (Mailcow parity): per-mailbox Argon2id PHC hashes
-- provisioned by mailox (its DB is the source of truth; hashes are
-- copied verbatim, plaintext never reaches dovecrate). `protocols`
-- scopes the credential (imap/pop3/sieve/dav/jmap); SMTP app
-- passwords are verified by mxwire against the mailox DB directly.

CREATE TABLE IF NOT EXISTS app_passwords (
    id            UUID PRIMARY KEY,
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    protocols     TEXT[] NOT NULL DEFAULT ARRAY['imap', 'pop3', 'dav'],
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_passwords_account
    ON app_passwords (account_id) WHERE active;

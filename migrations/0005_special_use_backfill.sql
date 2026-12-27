-- Backfill canonical special-use mailboxes (INBOX, Sent, Drafts,
-- Trash, Junk, Archive) for every existing account, enforce one
-- mailbox per special-use role per account, and recompute the quota
-- usage cache from the messages actually stored. Idempotent: safe to
-- run on every startup like the other migrations.

-- 1. Tag an existing mailbox that already carries a canonical name
--    (created by a client without SPECIAL-USE) with the role, unless
--    another mailbox of the account already holds that role.
UPDATE mailboxes m
SET special_use = d.role, updated_at = NOW()
FROM (VALUES
    ('INBOX', 'inbox'),
    ('Sent', 'sent'),
    ('Drafts', 'drafts'),
    ('Trash', 'trash'),
    ('Junk', 'junk'),
    ('Archive', 'archive')
) AS d(name, role)
WHERE LOWER(m.name) = LOWER(d.name)
  AND m.special_use IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM mailboxes other
      WHERE other.account_id = m.account_id
        AND other.special_use = d.role
  );

-- 2. Clear duplicate roles (keep the earliest-created mailbox) so the
--    unique index below can be created on legacy data.
UPDATE mailboxes m
SET special_use = NULL, updated_at = NOW()
WHERE m.special_use IS NOT NULL
  AND EXISTS (
      SELECT 1 FROM mailboxes other
      WHERE other.account_id = m.account_id
        AND other.special_use = m.special_use
        AND (other.created_at, other.id) < (m.created_at, m.id)
  );

-- 3. Create any canonical mailbox an account is still missing (no
--    mailbox holds the role and none carries the canonical name).
INSERT INTO mailboxes (id, account_id, name, special_use, uid_validity, next_uid, highest_modseq, subscribed)
SELECT gen_random_uuid(), a.id, d.name, d.role, d.uid_validity, 1, 1, TRUE
FROM accounts a
CROSS JOIN (VALUES
    ('INBOX', 'inbox', 1000),
    ('Sent', 'sent', 1001),
    ('Drafts', 'drafts', 1002),
    ('Trash', 'trash', 1003),
    ('Junk', 'junk', 1004),
    ('Archive', 'archive', 1005)
) AS d(name, role, uid_validity)
WHERE NOT EXISTS (
    SELECT 1 FROM mailboxes m
    WHERE m.account_id = a.id
      AND (m.special_use = d.role OR LOWER(m.name) = LOWER(d.name))
)
ON CONFLICT (account_id, name) DO NOTHING;

-- 4. One mailbox per special-use role per account (JMAP roles are
--    unique; RFC 6154 CREATE-SPECIAL-USE fails on duplicates).
CREATE UNIQUE INDEX IF NOT EXISTS idx_mailboxes_one_special_use_per_account
    ON mailboxes (account_id, special_use)
    WHERE special_use IS NOT NULL;

-- 5. Recompute quota usage from stored messages so the cache can
--    never drift from reality (accounts provisioned directly in the
--    database may have no quota_usage row at all).
INSERT INTO quota_usage (account_id, used_bytes, message_count, updated_at)
SELECT a.id,
       COALESCE(SUM(msg.size_bytes), 0),
       COUNT(msg.id),
       NOW()
FROM accounts a
LEFT JOIN messages msg ON msg.account_id = a.id
GROUP BY a.id
ON CONFLICT (account_id) DO UPDATE
SET used_bytes = EXCLUDED.used_bytes,
    message_count = EXCLUDED.message_count,
    updated_at = NOW();

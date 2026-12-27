-- ImportUsers: bulk account import, one chunk per transaction.

-- name: ImportReleaseAliases :exec
-- Expired aliases of the chunk's names neither match nor block.
DELETE FROM name_claims
WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND key = ANY(sqlc.arg(keys)::text[])
  AND NOT canonical AND expires_at <= sqlc.arg(now)::timestamptz;

-- name: ImportLockAccounts :exec
-- The accounts a merge may change, locked before the tenant's names.
SELECT id FROM users
WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND id = ANY(sqlc.arg(ids)::uuid[])
ORDER BY id FOR NO KEY UPDATE;

-- The ImportHitsByID, Email and Phone reads share one row shape: the matched
-- key, the account, and whether it is deleted.

-- name: ImportHitsByID :many
SELECT id::text AS key, id::text AS user_id, (deleted_at IS NOT NULL)::boolean AS deleted, false AS missing
FROM users WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND id = ANY(sqlc.arg(ids)::uuid[]);

-- name: ImportHitsByEmail :many
SELECT lower(email::text)::text AS key, id::text AS user_id, (deleted_at IS NOT NULL)::boolean AS deleted, false AS missing
FROM users WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND email = ANY(sqlc.arg(emails)::text[]::public.citext[]);

-- name: ImportHitsByPhone :many
SELECT COALESCE(phone_number, '')::text AS key, id::text AS user_id, (deleted_at IS NOT NULL)::boolean AS deleted, false AS missing
FROM users WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND phone_number = ANY(sqlc.arg(phones)::text[]);

-- name: ImportHitsByName :many
-- A live claim: a canonical name, a live alias or a hold no account has, and
-- what holds it (iam.NameHold). A hold no account has is a pending sign-up's
-- when it ends by pending_until, the longest a sign-up's code lasts, else a
-- purged account's.
SELECT c.key, c.owner_id::text AS user_id, COALESCE(u.deleted_at IS NOT NULL, false)::boolean AS deleted,
       (u.id IS NULL)::boolean AS missing,
       (CASE
         WHEN c.canonical AND u.deleted_at IS NULL THEN 'current'
         WHEN c.canonical THEN 'deleted'
         WHEN u.id IS NOT NULL THEN 'former'
         WHEN c.expires_at <= sqlc.arg(pending_until)::timestamptz THEN 'pending'
         ELSE 'purged'
       END)::text AS hold
FROM name_claims c LEFT JOIN users u ON u.id = c.owner_id AND u.tenant_id=c.tenant_id
WHERE c.tenant_id=sqlc.arg(tenant_id)::uuid AND c.key = ANY(sqlc.arg(keys)::text[])
  AND (c.canonical OR c.expires_at IS NULL OR c.expires_at > sqlc.arg(now)::timestamptz);

-- name: ImportNamesHeld :many
-- The keys a live claim holds.
SELECT key FROM name_claims
WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND key = ANY(sqlc.arg(keys)::text[])
  AND (canonical OR expires_at IS NULL OR expires_at > sqlc.arg(now)::timestamptz);

-- name: ImportMergeUser :one
-- LEAST and GREATEST ignore NULL: a known time fills an unknown one. Returns
-- the creation time it leaves.
WITH updated AS (
  UPDATE users SET
    public_metadata = public_metadata || sqlc.arg(public_metadata)::jsonb,
    created_at = LEAST(created_at, sqlc.narg(created_at)),
    preferred_language = COALESCE(preferred_language, sqlc.narg(preferred_language)),
    updated_at = now()
  WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND id = sqlc.arg(id)::uuid
  RETURNING id, tenant_id, created_at, last_login
), login_state AS (
  INSERT INTO user_login_state (user_id, tenant_id, last_login)
  SELECT u.id, u.tenant_id, GREATEST(u.last_login, sqlc.narg(last_login)::timestamptz)
  FROM updated u
  WHERE sqlc.narg(last_login)::timestamptz IS NOT NULL
  ON CONFLICT (user_id) DO UPDATE
  SET last_login = GREATEST(user_login_state.last_login, EXCLUDED.last_login)
)
SELECT created_at FROM updated;

-- name: ImportSoftDeleteUser :exec
-- A merged deletion, as of the source's instant.
UPDATE users SET deleted_at = sqlc.arg(deleted_at), updated_at = statement_timestamp()
WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND id = sqlc.arg(id)::uuid AND deleted_at IS NULL;

-- name: ImportMergePassword :execrows
-- Inserts an imported password row if missing, or propagates reset_required = true
-- onto an already-imported password that has never been reset/changed in AuthKit
-- (reset_completed_at IS NULL, unaffected by opportunistic bcrypt->argon2id rehash).
INSERT INTO user_passwords (user_id, password_hash, hash_algo, reset_required)
SELECT id, sqlc.arg(password_hash), sqlc.arg(hash_algo), sqlc.arg(reset_required) FROM users
WHERE tenant_id=sqlc.arg(tenant_id)::uuid AND id=sqlc.arg(user_id)::uuid
ON CONFLICT (user_id) DO UPDATE
SET reset_required = true
WHERE EXCLUDED.reset_required
  AND user_passwords.reset_completed_at IS NULL
  AND NOT user_passwords.reset_required;

-- name: ImportInsertUsers :many
-- users is a JSON array of users rows (column-named keys; a missing key is
-- NULL). A row losing a uniqueness race to another writer is not returned.
WITH inserted AS (
  INSERT INTO users (id,tenant_id,email, phone_number, username, banned, banned_at, banned_until,
                     ban_reason, public_metadata, created_at, updated_at, preferred_language, deleted_at, imported_at)
  SELECT r.id,sqlc.arg(tenant_id)::uuid,r.email, r.phone_number, r.username, r.banned, r.banned_at, r.banned_until,
         r.ban_reason, r.public_metadata, r.created_at, r.updated_at, r.preferred_language, r.deleted_at, now()
  FROM jsonb_populate_recordset(NULL::users, sqlc.arg(users)::jsonb) AS r
  ON CONFLICT DO NOTHING
  RETURNING id, tenant_id
), login_state AS (
  INSERT INTO user_login_state (user_id, tenant_id, last_login)
  SELECT i.id, i.tenant_id, r.last_login
  FROM inserted i
  JOIN jsonb_populate_recordset(NULL::users, sqlc.arg(users)::jsonb) AS r ON r.id = i.id
  WHERE r.last_login IS NOT NULL
  ON CONFLICT (user_id) DO UPDATE
  SET last_login = GREATEST(user_login_state.last_login, EXCLUDED.last_login)
)
SELECT id::text FROM inserted;

-- name: ImportClaimNames :exec
-- The inserted rows' names, free: the chunk holds their locks and matched them.
INSERT INTO name_claims (tenant_id, key, name, owner_id, canonical)
SELECT sqlc.arg(tenant_id)::uuid, k.key, k.name, k.owner_id, true
FROM unnest(sqlc.arg(keys)::text[], sqlc.arg(names)::text[], sqlc.arg(owner_ids)::uuid[]) AS k(key, name, owner_id);

-- name: ImportInsertPasswords :exec
INSERT INTO user_passwords (user_id, password_hash, hash_algo, reset_required)
SELECT k.user_id, k.password_hash, k.hash_algo, k.reset_required
FROM unnest(sqlc.arg(user_ids)::uuid[], sqlc.arg(password_hashes)::text[], sqlc.arg(hash_algos)::text[], sqlc.arg(reset_requireds)::boolean[])
  AS k(user_id, password_hash, hash_algo, reset_required)
JOIN users u ON u.id=k.user_id AND u.tenant_id=sqlc.arg(tenant_id)::uuid
ON CONFLICT (user_id) DO NOTHING;

-- name: ImportHeldProviders :many
-- The identities some account holds, verified or not.
SELECT p.issuer, p.subject FROM user_providers p
JOIN unnest(sqlc.arg(issuers)::text[], sqlc.arg(subjects)::text[]) AS k(issuer, subject)
  ON p.issuer = k.issuer AND p.subject = k.subject
WHERE p.tenant_id=sqlc.arg(tenant_id)::uuid;

-- name: ImportInsertProviders :execrows
-- An empty provider slug or provider email is stored as NULL.
INSERT INTO user_providers (user_id,tenant_id,issuer, provider_slug, subject, email_at_provider)
SELECT k.user_id,sqlc.arg(tenant_id)::uuid,k.issuer, NULLIF(k.provider_slug, ''), k.subject, NULLIF(k.email_at_provider, '')
FROM unnest(sqlc.arg(user_ids)::uuid[], sqlc.arg(issuers)::text[], sqlc.arg(provider_slugs)::text[],
            sqlc.arg(subjects)::text[], sqlc.arg(emails_at_provider)::text[])
  AS k(user_id, issuer, provider_slug, subject, email_at_provider)
JOIN users u ON u.id=k.user_id AND u.tenant_id=sqlc.arg(tenant_id)::uuid
ON CONFLICT DO NOTHING;

-- name: ImportSetBannedBy :exec
-- Records who banned imported accounts; a banner that is no account leaves
-- banned_by NULL.
UPDATE users u SET banned_by = k.banned_by
FROM unnest(sqlc.arg(user_ids)::uuid[], sqlc.arg(banned_by)::uuid[]) AS k(user_id, banned_by)
WHERE u.tenant_id=sqlc.arg(tenant_id)::uuid AND u.id = k.user_id AND u.banned AND u.banned_by IS NULL
  AND EXISTS(SELECT 1 FROM users b WHERE b.id = k.banned_by);

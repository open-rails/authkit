-- name: ResolveUsername :one
SELECT u.id::text AS id, u.username::text AS canonical_name, COALESCE(NOT c.canonical,false)::boolean AS is_alias, c.expires_at
FROM name_claims c JOIN users u ON u.id=c.owner_id
WHERE c.tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND c.key=sqlc.arg(key)::text
 AND (c.canonical OR c.expires_at IS NULL OR c.expires_at>sqlc.arg(at_time)::timestamptz)
 AND u.deleted_at IS NULL;

-- name: NameClaimsDeleteExpired :execrows
WITH expired AS (
 SELECT tenant_id,key FROM name_claims
 WHERE NOT canonical AND expires_at <= sqlc.arg(at_time)::timestamptz
 ORDER BY expires_at LIMIT 5000 FOR UPDATE SKIP LOCKED
)
DELETE FROM name_claims c USING expired e
WHERE c.tenant_id=e.tenant_id AND c.key=e.key
 AND NOT c.canonical AND c.expires_at <= sqlc.arg(at_time)::timestamptz;

-- name: NameClaimsLock :exec
-- Shares the tenant's lock and takes the keys' own in lock order, so opposite
-- renames cannot deadlock.
SELECT lock_name_claims(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,sqlc.arg(keys)::text[]);

-- name: NameClaimsLockAll :exec
-- Every name of the tenant, for an import: its other claims wait for it.
SELECT lock_all_name_claims(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid);

-- name: NameClaimHold :execrows
-- Holds key for a pending sign-up until expires_at, owned by the account it
-- becomes: a new hold, the owner's own renewed, or one in place of a lapsed
-- reservation. No row: the name is taken.
WITH locked AS MATERIALIZED (
 SELECT lock_name_claims(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid, ARRAY[sqlc.arg(key)::text])
)
INSERT INTO name_claims (tenant_id, key, name, owner_id, canonical, expires_at)
SELECT NULLIF(sqlc.arg(tenant_id)::text,'')::uuid, sqlc.arg(key)::text, sqlc.arg(name)::text, sqlc.arg(owner_id)::uuid, false, sqlc.arg(expires_at)::timestamptz FROM locked
ON CONFLICT (tenant_id, key) DO UPDATE SET owner_id = EXCLUDED.owner_id, name = EXCLUDED.name, expires_at = EXCLUDED.expires_at
WHERE NOT name_claims.canonical AND (name_claims.owner_id = EXCLUDED.owner_id OR name_claims.expires_at <= sqlc.arg(at_time)::timestamptz);

-- name: NameClaimRelease :exec
-- Frees a pending sign-up's hold. An account's claims are never touched.
DELETE FROM name_claims c
WHERE c.tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND c.key=sqlc.arg(key)::text AND c.owner_id=sqlc.arg(owner_id)::uuid
  AND NOT c.canonical AND c.expires_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = c.owner_id);

-- name: NameClaimCanonical :exec
SELECT claim_canonical_name(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,sqlc.arg(key)::text,sqlc.arg(name)::text,sqlc.arg(owner_id)::uuid,sqlc.arg(at_time)::timestamptz);

-- name: NameClaimRetire :exec
-- The canonical name becomes an alias until expires_at.
UPDATE name_claims SET canonical = false, expires_at = sqlc.arg(expires_at)::timestamptz
WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND key = sqlc.arg(key)::text AND owner_id = sqlc.arg(owner_id) AND canonical;

-- name: NameClaimsRetireOwner :exec
-- A purged account's username, and any reservation it held without an end,
-- reserved until expires_at; its former names keep their own expiry.
UPDATE name_claims SET canonical = false, expires_at = sqlc.arg(expires_at)::timestamptz
WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND owner_id = sqlc.arg(owner_id) AND (canonical OR expires_at IS NULL);

-- name: NameClaimTaken :one
SELECT EXISTS(SELECT 1 FROM name_claims WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND key = sqlc.arg(key)::text
  AND (canonical OR expires_at IS NULL OR expires_at > sqlc.arg(at_time)::timestamptz));

-- name: UserLastRenamedAt :one
SELECT last_renamed_at FROM users WHERE id = $1 AND deleted_at IS NULL;

-- name: NameClaimAliasesByUser :many
SELECT name, expires_at FROM name_claims
WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND owner_id = sqlc.arg(owner_id) AND NOT canonical
  AND (expires_at IS NULL OR expires_at > sqlc.arg(at_time)::timestamptz)
ORDER BY name;

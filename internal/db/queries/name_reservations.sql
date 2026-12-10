-- name: NameReservations :many
-- The tenant's live claims of the given holds, by key after a cursor, each
-- with what holds it, classified as ImportHitsByName does (the filter repeats
-- it). A live account's current name is none of them.
WITH candidates AS (
  SELECT c.key, c.name, c.owner_id::text AS owner_id, c.expires_at, u.deleted_at,
         (CASE
           WHEN u.id IS NOT NULL THEN 'former'
           WHEN c.expires_at <= sqlc.arg(pending_until)::timestamptz THEN 'pending'
           ELSE 'purged'
         END)::text AS hold
  FROM name_claims c
  LEFT JOIN users u ON u.id = c.owner_id AND u.tenant_id = c.tenant_id
  WHERE c.tenant_id = sqlc.arg(tenant_id)::uuid
    AND NOT c.canonical
    AND (c.expires_at IS NULL OR c.expires_at > sqlc.arg(now)::timestamptz)
    AND (sqlc.narg(key)::text IS NULL OR c.key = sqlc.narg(key)::text)
    AND c.key > sqlc.arg(after)::text
  UNION ALL
  SELECT c.key, c.name, c.owner_id::text AS owner_id, c.expires_at, u.deleted_at,
         'deleted'::text AS hold
  FROM users u
  JOIN name_claims c ON c.tenant_id = u.tenant_id AND c.owner_id = u.id AND c.canonical
  WHERE u.tenant_id = sqlc.arg(tenant_id)::uuid
    AND u.deleted_at IS NOT NULL
    AND (sqlc.narg(key)::text IS NULL OR c.key = sqlc.narg(key)::text)
    AND c.key > sqlc.arg(after)::text
)
SELECT key, name, owner_id, expires_at, deleted_at, hold
FROM candidates
WHERE hold = ANY(sqlc.arg(holds)::text[])
ORDER BY key
LIMIT sqlc.arg(page_limit)::bigint;

-- name: NameReservationsRelease :execrows
-- Frees reservations; an account's name, canonical, is never one.
DELETE FROM name_claims
WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND key = ANY(sqlc.arg(keys)::text[]) AND NOT canonical;

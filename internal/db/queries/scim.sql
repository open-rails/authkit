-- The SCIM service provider's reads (GET /scim/v2/Users). An address
-- matches only once verified: a SCIM User shows no other.

-- name: SCIMUsersMatching :many
SELECT * FROM users
WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND (id = ANY(sqlc.arg(ids)::uuid[])
   OR id = ANY(ARRAY(SELECT owner_id FROM name_claims WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid
                      AND canonical AND key = ANY(sqlc.arg(username_keys)::text[])))
   OR (email_verified AND email = ANY(sqlc.arg(emails)::text[]::public.citext[])))
ORDER BY id;

-- name: SCIMUsersPage :many
SELECT * FROM users WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid ORDER BY id LIMIT sqlc.arg(page_size) OFFSET sqlc.arg(skip);

-- name: SCIMUsersCount :one
SELECT count(*)::bigint FROM users WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid;

-- name: UserInfoSearch :many
-- Live accounts whose username's key contains key_pattern, or whose verified
-- email contains pattern in any case (pg_trgm GIN).
SELECT * FROM users u
WHERE u.tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND u.deleted_at IS NULL
  AND (u.id = ANY(ARRAY(SELECT c.owner_id FROM name_claims c WHERE c.tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid
                        AND c.canonical AND c.key LIKE sqlc.arg(key_pattern)::text))
       OR (u.email_verified AND u.email::text ILIKE sqlc.arg(pattern)::text))
ORDER BY u.id
LIMIT sqlc.arg(max_rows);

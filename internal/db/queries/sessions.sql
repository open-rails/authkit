-- Refresh-session queries.

-- name: SessionInsert :exec
INSERT INTO refresh_sessions (id, user_id, issuer, current_token_hash, expires_at, user_agent, ip_addr, last_authenticated_at, auth_methods, mfa_authenticated_at, dpop_jkt)
VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8, CASE WHEN 'mfa' = ANY($8::text[]) THEN now() END, sqlc.narg(dpop_jkt));

-- name: SessionByCurrentTokenHash :one
-- Loads the live refresh session along with the user's access/MFA gates,
-- freshness timestamps, and whether they hold any live group roles, so
-- ExchangeRefreshToken avoids separate users/MFA/freshness/role round trips.
SELECT s.id::text AS id, s.user_id, s.auth_methods, s.dpop_jkt,
       COALESCE(s.last_authenticated_at, s.created_at)::timestamptz AS fresh_since,
       s.mfa_authenticated_at,
       u.tenant_id::text AS tenant_id, u.deleted_at, u.banned, u.banned_until, u.mfa_required,
       EXISTS(SELECT 1 FROM mfa_settings ms WHERE ms.user_id = s.user_id)::boolean AS has_mfa_settings,
       COALESCE((SELECT array_agg(DISTINCT mf.method) FROM mfa_factors mf WHERE mf.user_id = s.user_id), '{}'::text[])::text[] AS factor_methods,
       EXISTS(SELECT 1 FROM user_passkeys pk WHERE pk.user_id = s.user_id)::boolean AS has_passkey,
       EXISTS(SELECT 1 FROM group_user_roles a JOIN permission_groups g ON g.id = a.permission_group_id WHERE a.user_id = s.user_id AND g.deleted_at IS NULL)::boolean AS has_group_roles,
       COALESCE((SELECT up.reset_required FROM user_passwords up WHERE up.user_id = s.user_id), false)::boolean AS password_reset_required
FROM refresh_sessions s
JOIN users u ON u.id = s.user_id
WHERE s.current_token_hash = $1 AND s.issuer = $2 AND s.revoked_at IS NULL
  AND u.tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid
  AND (s.expires_at IS NULL OR s.expires_at > now());

-- name: SessionByHistoricalTokenHash :one
-- A consumed token stays attributable for 90 days (SessionRotate). Only the
-- immediate predecessor can open the current grace seal; older hashes still
-- identify the session for reuse detection.
SELECT s.id::text AS id, s.user_id, s.auth_methods, s.expires_at,
       s.current_token_hash, s.previous_successor_sealed, s.previous_rotated_at, s.dpop_jkt,
       COALESCE(s.last_authenticated_at, s.created_at)::timestamptz AS fresh_since,
       s.mfa_authenticated_at,
       u.tenant_id::text AS tenant_id, u.deleted_at, u.banned, u.banned_until, u.mfa_required,
       EXISTS(SELECT 1 FROM mfa_settings ms WHERE ms.user_id = s.user_id)::boolean AS has_mfa_settings,
       COALESCE((SELECT array_agg(DISTINCT mf.method) FROM mfa_factors mf WHERE mf.user_id = s.user_id), '{}'::text[])::text[] AS factor_methods,
       EXISTS(SELECT 1 FROM user_passkeys pk WHERE pk.user_id = s.user_id)::boolean AS has_passkey,
       EXISTS(SELECT 1 FROM group_user_roles a JOIN permission_groups g ON g.id = a.permission_group_id WHERE a.user_id = s.user_id AND g.deleted_at IS NULL)::boolean AS has_group_roles,
       COALESCE((SELECT up.reset_required FROM user_passwords up WHERE up.user_id = s.user_id), false)::boolean AS password_reset_required
FROM refresh_token_history h
JOIN refresh_sessions s ON s.id = h.session_id
JOIN users u ON u.id = s.user_id
WHERE h.token_hash = $1 AND s.issuer = $2 AND s.revoked_at IS NULL
  AND u.tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid;

-- name: SessionRotate :execrows
-- Record the consumed hash and rotate in one statement. The CAS admits one
-- writer; an insertion failure rolls back the rotation, and a lost CAS inserts
-- no history. The row's latest seal still re-delivers the same successor to
-- concurrent holders of the immediate predecessor.
--
-- A session opened without a deadline gets one from expires_at, when given.
--
-- The session's history older than 90 days goes. A copied token is caught when
-- its second holder presents it; a thief who refreshes first is caught when the
-- victim's client next refreshes, so a victim away longer than 90 days no
-- longer exposes it. Past the bound, a retired token is refused as unknown.
WITH rotated AS (
  UPDATE refresh_sessions
  SET current_token_hash = sqlc.arg(new_token_hash), last_used_at = now(),
      user_agent = sqlc.arg(user_agent), ip_addr = sqlc.arg(ip_addr),
      previous_successor_sealed = sqlc.arg(previous_successor_sealed), previous_rotated_at = now(),
      expires_at = COALESCE(expires_at, sqlc.narg(expires_at)::timestamptz)
  WHERE id = sqlc.arg(id) AND current_token_hash = sqlc.arg(expected_current_token_hash)
    AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
  RETURNING id
), pruned AS (
  DELETE FROM refresh_token_history
  WHERE session_id = (SELECT id FROM rotated) AND consumed_at < now() - interval '90 days'
)
INSERT INTO refresh_token_history (session_id, token_hash)
SELECT id, sqlc.arg(expected_current_token_hash) FROM rotated;

-- name: SessionsListByUser :many
-- last_authenticated_at and revoked_at are intentionally NOT selected: the
-- session-list handler never renders them, and revoked_at is always NULL here
-- (the WHERE clause filters to non-revoked rows), so reading them was pure
-- over-fetch (#230).
SELECT id::text, created_at, last_used_at, expires_at,
       user_agent, CASE WHEN ip_addr IS NULL THEN NULL ELSE NULLIF(host(ip_addr)::text, '') END AS ip_addr
FROM refresh_sessions
WHERE user_id = $1 AND issuer = $2 AND (revoked_at IS NULL);

-- name: SessionFreshSince :one
SELECT COALESCE(last_authenticated_at, created_at)::timestamptz AS fresh_since,
       auth_methods, mfa_authenticated_at, dpop_jkt
FROM refresh_sessions
WHERE id = sqlc.arg(session_id)::uuid
  AND user_id = sqlc.arg(user_id)::uuid
  AND issuer = $3
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now());

-- name: SessionMarkAuthenticated :execrows
-- Retain proven methods, but an email-only MFA refresh cannot carry an old
-- strong-factor marker into new privileged freshness. MFA time moves only
-- when the current ceremony proves a second factor.
UPDATE refresh_sessions
SET last_authenticated_at = now(),
    auth_methods = ARRAY(
      SELECT DISTINCT proof.method
      FROM unnest(auth_methods || sqlc.arg(auth_methods)::text[]) AS proof(method)
      WHERE NOT ('email' = ANY(sqlc.arg(auth_methods)::text[]) AND 'mfa' = ANY(sqlc.arg(auth_methods)::text[]))
         OR proof.method NOT IN ('swk', 'totp', 'sms', 'backup_code', 'device_key')
    ),
    mfa_authenticated_at = CASE WHEN 'mfa' = ANY(sqlc.arg(auth_methods)::text[]) THEN now() ELSE mfa_authenticated_at END
WHERE id = sqlc.arg(session_id)::uuid
  AND user_id = sqlc.arg(user_id)::uuid
  AND issuer = sqlc.arg(issuer)
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now());

-- name: SessionRevokeByIDForUser :one
UPDATE refresh_sessions SET revoked_at = now()
WHERE id = $1 AND user_id = $2 AND issuer = $3 AND revoked_at IS NULL
RETURNING id::text;

-- name: SessionsRevokeAll :many
-- issuers is the revocation scope: this issuer alone, or every account issuer.
-- keep_session_id (optional) survives, e.g. the session changing the password.
UPDATE refresh_sessions SET revoked_at = now()
WHERE user_id = sqlc.arg(user_id) AND issuer = ANY(sqlc.arg(issuers)::text[])
  AND (sqlc.narg(keep_session_id)::uuid IS NULL OR id <> sqlc.narg(keep_session_id)::uuid)
  AND revoked_at IS NULL
RETURNING id::text, issuer;

-- name: SessionsRevokePasswordByUser :many
-- Ends every password-established session for one user while leaving OAuth,
-- passkey, Solana, and passwordless sessions intact.
UPDATE refresh_sessions SET revoked_at = now()
WHERE user_id = sqlc.arg(user_id)
  AND issuer = ANY(sqlc.arg(issuers)::text[])
  AND 'pwd' = ANY(auth_methods)
  AND revoked_at IS NULL
RETURNING id::text, issuer;

-- name: SessionsRevokeAllFlaggedPassword :execrows
-- Ends every active password-established session in the tenant whose account
-- requires a password reset, leaving OAuth, passkey, and wallet sessions intact.
UPDATE refresh_sessions rs SET revoked_at = now()
FROM user_passwords up, users u
WHERE rs.user_id = up.user_id
  AND u.id = up.user_id
  AND u.tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid
  AND up.reset_required = true
  AND 'pwd' = ANY(rs.auth_methods)
  AND rs.revoked_at IS NULL;

-- name: SessionsCountActiveOutsideIssuers :one
-- Live sessions an account-wide revocation could not reach: issuers missing
-- from the configured account issuer set.
SELECT count(*) FROM refresh_sessions
WHERE user_id = sqlc.arg(user_id) AND NOT (issuer = ANY(sqlc.arg(issuers)::text[]))
  AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now());

-- name: SessionsCountActive :one
SELECT count(*) FROM refresh_sessions
WHERE user_id = $1 AND issuer = $2 AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now());

-- name: SessionsEvictOldest :many
UPDATE refresh_sessions SET revoked_at = now()
WHERE id IN (
  SELECT id FROM refresh_sessions
  WHERE user_id = sqlc.arg(user_id)::uuid AND issuer = sqlc.arg(issuer)::text AND revoked_at IS NULL
    AND (expires_at IS NULL OR expires_at > now())
  ORDER BY last_used_at ASC
  LIMIT sqlc.arg(evict_count)::bigint
)
RETURNING id::text;

-- name: SessionsDeleteRevokedOrExpiredBatch :execrows
-- One bounded GC batch (#325): collect up to batch_size dead sessions through
-- the two partial indexes (revoked / expired) with SKIP LOCKED so concurrent
-- sweeps do not block each other. Callers loop until a short batch. History
-- rows cascade.
WITH revoked AS (
    SELECT id FROM refresh_sessions
    WHERE revoked_at IS NOT NULL
    LIMIT sqlc.arg(batch_size)::bigint
    FOR UPDATE SKIP LOCKED
), expired AS (
    SELECT id FROM refresh_sessions
    WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= NOW()
    LIMIT sqlc.arg(batch_size)::bigint
    FOR UPDATE SKIP LOCKED
), batch AS (
    SELECT id FROM (
        SELECT id FROM revoked
        UNION ALL
        SELECT id FROM expired
    ) dead
    LIMIT sqlc.arg(batch_size)::bigint
)
DELETE FROM refresh_sessions
WHERE id IN (SELECT id FROM batch);

-- name: SessionFreshSinceForUpdate :one
SELECT COALESCE(last_authenticated_at, created_at)::timestamptz AS fresh_since, auth_methods, mfa_authenticated_at
FROM refresh_sessions
WHERE id = sqlc.arg(session_id)::uuid AND user_id = sqlc.arg(user_id)::uuid
  AND issuer = sqlc.arg(issuer) AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
FOR UPDATE;

-- name: SessionProvedPassword :one
-- Whether the user's live session session_id signed in with a password.
SELECT ('pwd' = ANY(auth_methods))::boolean AS proved
FROM refresh_sessions
WHERE id = sqlc.arg(session_id)::uuid AND user_id = sqlc.arg(user_id)::uuid AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now());

-- name: UserSessionLive :one
-- The session check (#412): whether the account is usable, and whether the
-- sign-in it names (session_id or device_key_id; '' = none) is still a live
-- refresh session or device key of the account.
SELECT EXISTS(SELECT 1 FROM usable_users WHERE id = sqlc.arg(user_id)::uuid)::boolean AS usable,
  (sqlc.arg(session_id)::text = '' AND sqlc.arg(device_key_id)::text = ''
   OR EXISTS(SELECT 1 FROM refresh_sessions rs WHERE rs.id = NULLIF(sqlc.arg(session_id)::text, '')::uuid AND rs.user_id = sqlc.arg(user_id)::uuid
     AND rs.revoked_at IS NULL AND (rs.expires_at IS NULL OR rs.expires_at > now())
     AND NOT ('pwd' = ANY(rs.auth_methods) AND COALESCE((SELECT up.reset_required FROM user_passwords up WHERE up.user_id = rs.user_id), false)))
   OR EXISTS(SELECT 1 FROM user_device_keys WHERE id = NULLIF(sqlc.arg(device_key_id)::text, '')::uuid AND user_id = sqlc.arg(user_id)::uuid
     AND revoked_at IS NULL))::boolean AS signed_in;

-- name: AccountSessionLive :one
-- Single PK probe on users for tenant ownership, usability, and basic contact
-- fields, paired with the session/device-key liveness check.
SELECT COALESCE(CASE WHEN u.deleted_at IS NULL THEN u.tenant_id::text END, '')::text AS tenant_id,
  COALESCE(u.deleted_at IS NULL AND NOT ban_in_force(u.banned, u.banned_until), false)::boolean AS usable,
  (sqlc.arg(session_id)::text = '' AND sqlc.arg(device_key_id)::text = ''
   OR EXISTS(SELECT 1 FROM refresh_sessions rs WHERE rs.id = NULLIF(sqlc.arg(session_id)::text, '')::uuid AND rs.user_id = sqlc.arg(user_id)::uuid
     AND rs.revoked_at IS NULL AND (rs.expires_at IS NULL OR rs.expires_at > now())
     AND NOT ('pwd' = ANY(rs.auth_methods) AND COALESCE((SELECT up.reset_required FROM user_passwords up WHERE up.user_id = rs.user_id), false)))
   OR EXISTS(SELECT 1 FROM user_device_keys WHERE id = NULLIF(sqlc.arg(device_key_id)::text, '')::uuid AND user_id = sqlc.arg(user_id)::uuid
     AND revoked_at IS NULL))::boolean AS signed_in,
  CASE WHEN u.deleted_at IS NULL THEN u.email::text END AS email,
  COALESCE(u.deleted_at IS NULL AND u.email_verified, false)::boolean AS email_verified,
  COALESCE(CASE WHEN u.deleted_at IS NULL THEN u.username END, '')::text AS username
FROM (SELECT 1) AS _one
LEFT JOIN users u ON u.id = sqlc.arg(user_id)::uuid;

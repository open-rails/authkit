-- User-row queries. A user read selects the whole row, so every read returns
-- db.User: the engine's one user type.

-- name: UserByID :one
SELECT * FROM users_with_login_state() WHERE id = sqlc.arg(id)::uuid;

-- name: UserByEmail :one
SELECT * FROM users_with_login_state() WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND email = lower(sqlc.arg(email)::text)::public.citext;

-- name: UserByPhone :one
SELECT * FROM users_with_login_state() WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND phone_number = sqlc.narg(phone)::text;

-- name: UserByUsername :one
-- The account whose name has key, deleted or not.
SELECT * FROM users_with_login_state() WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND id = (
  SELECT owner_id FROM name_claims WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND key = sqlc.arg(key)::text AND canonical);

-- name: TenantUserByID :one
SELECT * FROM users_with_login_state() WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND id=sqlc.arg(id)::uuid;

-- name: UserSetPhoneVerifiedByIDAndPhone :exec
UPDATE users
SET phone_verified = true
WHERE id = $1 AND phone_number = $2;

-- name: UserEmailOrUsernameTaken :one
SELECT
  EXISTS(SELECT 1 FROM users WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND email = lower(sqlc.arg(email)::text)::public.citext)::boolean AS email_taken,
  EXISTS(SELECT 1 FROM name_claims WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND key=sqlc.arg(username_key)::text AND (canonical OR expires_at IS NULL OR expires_at>sqlc.arg(at_time)::timestamptz))::boolean AS username_taken;

-- name: UserPhoneOrUsernameTaken :one
SELECT
  EXISTS(SELECT 1 FROM users WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND phone_number = sqlc.arg(phone)::text)::boolean AS phone_taken,
  EXISTS(SELECT 1 FROM name_claims WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND key=sqlc.arg(username_key)::text AND (canonical OR expires_at IS NULL OR expires_at>sqlc.arg(at_time)::timestamptz))::boolean AS username_taken;

-- name: UserSetPreferredLanguage :exec
UPDATE users
SET preferred_language = $2,
    updated_at = now()
WHERE id = sqlc.arg(id)::uuid;

-- name: UserPreferredLanguage :one
SELECT COALESCE(preferred_language, '')::text AS language
FROM users
WHERE id = sqlc.arg(id)::uuid;

-- name: UserSetMFARequirement :exec
UPDATE users SET mfa_required = sqlc.arg(mfa_required), updated_at = now()
WHERE id = sqlc.arg(id)::uuid;

-- name: UserInsert :one
WITH claim AS MATERIALIZED (
 SELECT claim_canonical_name(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,sqlc.arg(username_key)::text,sqlc.arg(username)::text,sqlc.arg(id)::uuid,sqlc.arg(at_time)::timestamptz)
)
INSERT INTO users (id,tenant_id,email,username)
SELECT sqlc.arg(id)::uuid,NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,NULLIF(lower(sqlc.arg(email)::text), ''),sqlc.arg(username) FROM claim
RETURNING *;

-- name: UserImportInsert :exec
WITH claim AS MATERIALIZED (
 SELECT claim_canonical_name(NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,sqlc.arg(username_key)::text,sqlc.arg(username)::text,sqlc.arg(id)::uuid,sqlc.arg(at_time)::timestamptz)
)
INSERT INTO users (
  id,tenant_id,email,phone_number,username,email_verified,phone_verified,
  banned, banned_at, banned_until, ban_reason, banned_by, public_metadata
)
SELECT
  sqlc.arg(id)::uuid,NULLIF(sqlc.arg(tenant_id)::text,'')::uuid,sqlc.narg(email),sqlc.narg(phone_number),sqlc.arg(username),sqlc.arg(email_verified),sqlc.arg(phone_verified),
  sqlc.arg(banned), sqlc.narg(banned_at), sqlc.narg(banned_until), sqlc.narg(ban_reason), sqlc.narg(banned_by)::uuid, sqlc.arg(public_metadata)::jsonb
FROM claim;

-- name: UserSetEmailVerified :exec
UPDATE users SET email_verified = $2, updated_at = NOW() WHERE id = $1;

-- name: UserPasswordInsert :exec
INSERT INTO user_passwords (user_id, password_hash, hash_algo)
VALUES ($1, $2, 'argon2id');

-- name: UserSetLastLogin :exec
INSERT INTO user_login_state (user_id, tenant_id, last_login)
SELECT id, tenant_id, GREATEST(last_login, sqlc.arg(last_login)::timestamptz) FROM users WHERE id = sqlc.arg(id)::uuid
ON CONFLICT (user_id) DO UPDATE
SET last_login = GREATEST(user_login_state.last_login, EXCLUDED.last_login);

-- name: UserClearBan :exec
UPDATE users SET banned = false, banned_at = NULL, banned_until = NULL, ban_reason = NULL, banned_by = NULL, updated_at = NOW() WHERE id = $1;

-- name: UserBan :exec
-- A NULL banned_at is a ban of unknown start.
UPDATE users
SET banned = true, banned_at = sqlc.narg(banned_at), banned_until = sqlc.narg(banned_until), ban_reason = sqlc.narg(ban_reason), banned_by = sqlc.narg(banned_by), updated_at = NOW()
WHERE id = sqlc.arg(id);

-- name: UserSoftDelete :exec
UPDATE users SET deleted_at = statement_timestamp(), updated_at = statement_timestamp() WHERE id = $1;

-- name: UserPasswordRow :one
SELECT password_hash, hash_algo, reset_required
FROM user_passwords WHERE user_id = $1;

-- name: UserPasswordUpsert :exec
INSERT INTO user_passwords (user_id, password_hash, hash_algo, reset_required, reset_completed_at)
VALUES ($1, $2, $3, false, NOW())
ON CONFLICT (user_id) DO UPDATE
SET password_hash = EXCLUDED.password_hash,
    hash_algo = EXCLUDED.hash_algo,
    reset_required = false,
    reset_completed_at = NOW(),
    password_updated_at = NOW();

-- name: UserPasswordSetResetRequired :execrows
UPDATE user_passwords
SET reset_required = sqlc.arg(reset_required),
    reset_completed_at = CASE WHEN sqlc.arg(reset_required)::boolean THEN NULL ELSE NOW() END
WHERE user_id = sqlc.arg(user_id);

-- name: UserPasswordResetRequired :one
SELECT COALESCE((
  SELECT (reset_required OR hash_algo = 'legacy-reset-required')
  FROM user_passwords
  WHERE user_id = $1
), false)::boolean AS reset_required;

-- name: UserPasswordRequireResetAll :execrows
-- Flags every passworded account in the tenant, including soft-deleted accounts
-- still in their 30-day recovery window, so restored accounts cannot sign in
-- with a compromised password.
UPDATE user_passwords up
SET reset_required = true,
    reset_completed_at = NULL
FROM users u
WHERE up.user_id = u.id
  AND u.tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid
  AND up.reset_required = false;

-- name: UserDeleteHard :exec
DELETE FROM users WHERE id = $1;

-- name: UserApplyEmailChange :exec
UPDATE users SET email = lower(sqlc.arg(email)::text), email_verified = true, updated_at = NOW() WHERE id = $1;

-- name: UserApplyPhoneChange :exec
UPDATE users SET phone_number = $2, phone_verified = true, updated_at = NOW() WHERE id = $1;

-- name: UserCredentialVersion :one
SELECT credential_version, email, phone_number
FROM users WHERE id = $1;

-- name: UserCredentialVersionForUpdate :one
-- All credential changes acquire this account lock before credential/session rows.
SELECT credential_version, email, phone_number, username, deleted_at, banned, banned_until
FROM users WHERE id = $1 FOR UPDATE;

-- name: UserAdvanceCredentialVersion :exec
UPDATE users SET credential_version = credential_version + 1 WHERE id = $1;

-- name: UserPasswordRehash :exec
-- Opportunistic rehash cannot overwrite a password changed after verification.
UPDATE user_passwords SET password_hash = sqlc.arg(new_hash), hash_algo = 'argon2id'
WHERE user_id = sqlc.arg(user_id) AND password_hash = sqlc.arg(old_hash);

-- name: UserPasswordDelete :exec
DELETE FROM user_passwords WHERE user_id = $1;

-- name: UserNameForUpdate :one
SELECT username, last_renamed_at FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE;

-- name: UserSetUsernameSpelling :exec
-- The same key respelled, its claim first: no alias or cooldown.
UPDATE users SET username = sqlc.arg(username), updated_at = sqlc.arg(at_time)::timestamptz WHERE id = sqlc.arg(id);

-- name: UserRename :exec
UPDATE users SET username = sqlc.arg(username), last_renamed_at = sqlc.arg(at_time)::timestamptz, updated_at = sqlc.arg(at_time)::timestamptz
WHERE id = sqlc.arg(id);

-- name: ContactState :one
-- An account is unproven when it has an address and none is verified.
SELECT ((email IS NOT NULL OR phone_number IS NOT NULL)
        AND NOT ((email IS NOT NULL AND email_verified) OR (phone_number IS NOT NULL AND phone_verified)))::boolean AS unproven,
       COALESCE(email::text, phone_number, '')::text AS identifier,
       (CASE WHEN email IS NOT NULL THEN 'email' ELSE 'phone' END)::text AS channel
FROM users WHERE id = $1;

-- name: ContactStateForUpdate :one
SELECT ((email IS NOT NULL OR phone_number IS NOT NULL)
        AND NOT ((email IS NOT NULL AND email_verified) OR (phone_number IS NOT NULL AND phone_verified)))::boolean AS unproven,
       COALESCE(email::text, phone_number, '')::text AS identifier,
       (CASE WHEN email IS NOT NULL THEN 'email' ELSE 'phone' END)::text AS channel
FROM users WHERE id = $1 FOR UPDATE;

-- name: UserSetEmail :exec
-- A new address is unverified; setting the current one changes nothing.
UPDATE users SET email = sqlc.narg(email), email_verified = false, updated_at = now()
WHERE id = sqlc.arg(id) AND email IS DISTINCT FROM sqlc.narg(email)::text::public.citext;

-- name: UserSetPhone :exec
UPDATE users SET phone_number = sqlc.narg(phone_number), phone_verified = false, updated_at = now()
WHERE id = sqlc.arg(id) AND phone_number IS DISTINCT FROM sqlc.narg(phone_number);

-- name: UserSetEmailVerifiedIfPresent :execrows
-- Verifying needs an address; no row changes without one.
UPDATE users SET email_verified = sqlc.arg(verified), updated_at = now()
WHERE id = sqlc.arg(id) AND (NOT sqlc.arg(verified)::boolean OR email IS NOT NULL);

-- name: UserSetPhoneVerifiedIfPresent :execrows
UPDATE users SET phone_verified = sqlc.arg(verified), updated_at = now()
WHERE id = sqlc.arg(id) AND (NOT sqlc.arg(verified)::boolean OR phone_number IS NOT NULL);

-- name: UserSetPublicMetadata :exec
-- Replaces the public metadata (PatchPublicMetadata merges in Go).
UPDATE users SET public_metadata = sqlc.arg(public_metadata)::jsonb, updated_at = now()
WHERE id = sqlc.arg(id);

-- name: UserPublicMetadata :one
SELECT public_metadata FROM users WHERE id = sqlc.arg(id)::uuid;

-- name: UserBanInForce :one
SELECT ban_in_force(banned, banned_until)::boolean AS in_force
FROM users WHERE id = $1;

-- name: MFASettingsDelete :exec
DELETE FROM mfa_settings WHERE user_id = $1;

-- name: AccountDeletionSetDeletedBy :exec
-- Records who deleted an account that is already deleted.
UPDATE account_deletions SET deleted_by = sqlc.narg(deleted_by)::uuid WHERE user_id = sqlc.arg(user_id) AND state = 'deleted';

-- name: AccountDeletionPurgeNow :one
-- Closes the recovery window without extending an already-expired deadline.
UPDATE account_deletions SET purge_at = LEAST(purge_at, statement_timestamp())
WHERE user_id = $1 AND state = 'deleted'
RETURNING *;

-- name: TenantUsersByIDs :many
SELECT * FROM users_with_login_state() WHERE tenant_id=NULLIF(sqlc.arg(tenant_id)::text,'')::uuid AND id=ANY(sqlc.arg(ids)::uuid[]);

-- name: TenantUserInfoByIDs :many
-- Narrow lookup for UserInfo without joining user_login_state.
SELECT id, username, email, email_verified
FROM users
WHERE tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid
  AND id = ANY(sqlc.arg(ids)::uuid[])
  AND deleted_at IS NULL;

-- name: TenantRecipientsByIDs :many
-- Narrow lookup for Contacts/Recipients without joining user_login_state.
SELECT id, username, email, email_verified, phone_number, phone_verified
FROM users
WHERE tenant_id = NULLIF(sqlc.arg(tenant_id)::text, '')::uuid
  AND id = ANY(sqlc.arg(ids)::uuid[])
  AND deleted_at IS NULL;

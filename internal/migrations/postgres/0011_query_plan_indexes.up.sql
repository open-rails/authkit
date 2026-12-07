-- Tenant-scoped directory sort indexes, provisioning retry partial index, and
-- session-event read/metric indexes.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- ListUsers filters by tenant_id and sorts with NULLS LAST and matching id
-- tie-break direction. Replace the non-tenant, mismatched-direction admin
-- indexes with tenant-prefixed ones matching ListUsers' exact ORDER BY.
CREATE INDEX IF NOT EXISTS users_admin_tenant_created_idx
  ON users (tenant_id, created_at DESC NULLS LAST, id DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS users_admin_tenant_last_login_idx
  ON users (tenant_id, last_login DESC NULLS LAST, id DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS users_admin_tenant_username_idx
  ON users (tenant_id, username ASC NULLS LAST, id ASC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS users_admin_tenant_email_idx
  ON users (tenant_id, email ASC NULLS LAST, id ASC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS users_admin_tenant_banned_idx
  ON users (tenant_id, created_at DESC NULLS LAST, id DESC)
  WHERE deleted_at IS NULL AND banned;
CREATE INDEX IF NOT EXISTS users_admin_tenant_deleted_idx
  ON users (tenant_id, created_at DESC NULLS LAST, id DESC)
  WHERE deleted_at IS NOT NULL;
DROP INDEX IF EXISTS users_admin_created_idx;
DROP INDEX IF EXISTS users_admin_last_login_idx;
DROP INDEX IF EXISTS users_admin_username_idx;
DROP INDEX IF EXISTS users_admin_email_idx;
DROP INDEX IF EXISTS users_admin_banned_idx;

-- ProvisioningTargetRan checks whether any change for (issuer, target) is
-- waiting on a retry (attempts > 0).
CREATE INDEX IF NOT EXISTS provisioning_changes_retrying_idx
  ON provisioning_changes (issuer, target)
  WHERE attempts > 0;

-- UserMetricsSignedIn counts native sign-ins in a time window (index-only scan
-- over occurred_at and user_id); SessionEventsByUser keyset-pages by
-- (occurred_at DESC, id DESC).
CREATE INDEX IF NOT EXISTS session_events_signed_in_idx
  ON session_events (occurred_at, user_id)
  WHERE event = 'session_created' AND import_id IS NULL;
CREATE INDEX IF NOT EXISTS session_events_user_occurred_id_idx
  ON session_events (user_id, occurred_at DESC, id DESC);
DROP INDEX IF EXISTS session_events_user_occurred_idx;

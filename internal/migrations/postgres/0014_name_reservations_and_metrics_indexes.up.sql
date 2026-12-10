-- Name reservation and user-metrics registration indexes (#520).
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- Non-canonical name claims (former, pending, purged) are a tiny fraction of
-- name_claims (~0.05%). A partial index lets NameReservations avoid scanning
-- every active account's canonical name claim.
CREATE INDEX IF NOT EXISTS name_claims_noncanonical_key_idx
  ON name_claims (tenant_id, key)
  WHERE NOT canonical;

-- Index-only scan for UserMetricsRegistered (WHERE imported_at IS NULL).
CREATE INDEX IF NOT EXISTS users_registered_created_idx
  ON users (tenant_id, created_at)
  WHERE imported_at IS NULL;

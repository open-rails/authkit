-- The users overview: when an account was imported rather than registered,
-- and which accounts were active on which UTC day.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

ALTER TABLE users ADD COLUMN imported_at timestamptz;
COMMENT ON COLUMN users.imported_at IS 'When ImportUsers created the account; NULL for one created here. Registrations count only those.';
CREATE INDEX users_tenant_imported_idx ON users (tenant_id, imported_at) WHERE imported_at IS NOT NULL;

-- One row per account per UTC day it made an authenticated request, signed
-- in or refreshed: written once, at the first. PostgreSQL 18's skip scan
-- serves the account's cascade and the retention sweep from the key.
CREATE TABLE user_activity_days (
  tenant_id uuid NOT NULL,
  day date NOT NULL,
  user_id uuid NOT NULL,
  CONSTRAINT user_activity_days_pkey PRIMARY KEY (tenant_id, day, user_id),
  CONSTRAINT user_activity_days_user_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE user_activity_days IS 'Accounts active on a UTC day, and nothing else about them. Retention: 400 days (the maintenance sweep); an account''s rows go with it.';

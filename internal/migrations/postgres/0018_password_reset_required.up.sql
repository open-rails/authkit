SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- Track accounts whose existing password must be reset before signing in again
-- (e.g., incident forced reset or imported flagged legacy accounts). Keeping
-- the flag on user_passwords preserves the existing hash so login only triggers
-- a reset email on the right password and password reset rejects reusing it.
-- reset_completed_at is stamped whenever a user sets a new password via reset
-- or change-password (not on opportunistic bcrypt->argon2id rehash), so
-- incremental legacy syncs never re-flag accounts that already reset in AuthKit.
ALTER TABLE user_passwords
  ADD COLUMN IF NOT EXISTS reset_required boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS reset_completed_at timestamptz;

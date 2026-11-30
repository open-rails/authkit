-- A ban's start can be unknown: an imported ban whose source recorded none.
-- banned marks a stored ban, which banned_at did; banned_at is its start.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

ALTER TABLE users ADD COLUMN banned boolean NOT NULL DEFAULT false;
-- Before the triggers below watch banned: marking existing bans changes
-- nothing they show.
UPDATE users SET banned = true WHERE banned_at IS NOT NULL;
ALTER TABLE users DROP CONSTRAINT users_ban_chk,
  -- A ban is stored exactly while banned is set.
  ADD CONSTRAINT users_ban_chk CHECK (banned OR num_nulls(banned_at, banned_until, ban_reason, banned_by) = 4);
COMMENT ON COLUMN users.banned IS 'A ban is stored: in force, or a temporary one past banned_until that nobody lifted';
COMMENT ON COLUMN users.banned_at IS 'When the ban began. NULL on a stored ban = unknown: one another system imposed and recorded no start of';

DROP INDEX users_admin_banned_idx;
CREATE INDEX users_admin_banned_idx
  ON users (id)
  WHERE deleted_at IS NULL AND banned;

-- The one test of a ban in force: an expired temporary ban is no ban. It
-- inlines, so the partial ban index still serves it.
CREATE FUNCTION ban_in_force(banned boolean, banned_until timestamptz) RETURNS boolean
LANGUAGE sql STABLE
RETURN banned AND (banned_until IS NULL OR banned_until > statement_timestamp());

CREATE OR REPLACE VIEW usable_users AS
SELECT id FROM users
WHERE deleted_at IS NULL AND NOT ban_in_force(banned, banned_until);

DROP FUNCTION ban_in_force(timestamptz, timestamptz);

-- A ban of unknown start changes banned alone: what watched banned_at
-- watches it too.
CREATE OR REPLACE FUNCTION invalidate_recovery_grants() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
  IF ROW(NEW.email, NEW.phone_number, NEW.email_verified, NEW.phone_verified,
         NEW.banned, NEW.banned_at, NEW.banned_until, NEW.deleted_at)
     IS DISTINCT FROM
     ROW(OLD.email, OLD.phone_number, OLD.email_verified, OLD.phone_verified,
         OLD.banned, OLD.banned_at, OLD.banned_until, OLD.deleted_at) THEN
    NEW.credential_version := OLD.credential_version + 1;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER users_profile_updated ON users;
CREATE TRIGGER users_profile_updated
  BEFORE UPDATE OF email, email_verified, username, deleted_at, banned, banned_at, banned_until ON users
  FOR EACH ROW
  WHEN (ROW(OLD.email, OLD.email_verified, OLD.username, OLD.deleted_at, OLD.banned, OLD.banned_at, OLD.banned_until)
        IS DISTINCT FROM ROW(NEW.email, NEW.email_verified, NEW.username, NEW.deleted_at, NEW.banned, NEW.banned_at, NEW.banned_until))
  EXECUTE FUNCTION provisioning_touch_profile();

DROP TRIGGER users_provisioning_update ON users;
CREATE TRIGGER users_provisioning_update
  AFTER UPDATE OF email, email_verified, username, deleted_at, banned, banned_at, banned_until ON users
  FOR EACH ROW
  WHEN (ROW(OLD.email, OLD.email_verified, OLD.username, OLD.deleted_at, OLD.banned, OLD.banned_at, OLD.banned_until)
        IS DISTINCT FROM ROW(NEW.email, NEW.email_verified, NEW.username, NEW.deleted_at, NEW.banned, NEW.banned_at, NEW.banned_until))
  EXECUTE FUNCTION provisioning_record_change();

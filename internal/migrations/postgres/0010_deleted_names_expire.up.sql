-- A deleted account's name frees 90 days (2160 hours,
-- naming.DeletedNameReservation) after its deletion: the 30-day recovery
-- window, then 60 days after the purge. A purge used to keep it for good.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- Reservations purges kept for good expire 90 days after their account's
-- recorded deletion; where none is on record, the deletion counts as now.
-- A live account's names are untouched.
UPDATE name_claims c
SET expires_at = COALESCE(
  (SELECT max(d.deleted_at) FROM account_deletions d
   WHERE d.user_id = c.owner_id AND d.tenant_id = c.tenant_id AND d.state = 'purged'),
  now()) + interval '2160 hours'
WHERE NOT c.canonical AND c.expires_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = c.owner_id);

-- An account row deleted outside the purge reserves its names the same way,
-- from its deletion (the delete itself when it was never soft-deleted).
CREATE OR REPLACE FUNCTION retire_account_names() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id THEN
   RAISE EXCEPTION 'account and tenant identity are immutable' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 UPDATE name_claims SET canonical=false, expires_at=COALESCE(OLD.deleted_at, statement_timestamp()) + interval '2160 hours'
 WHERE tenant_id=OLD.tenant_id AND owner_id=OLD.id AND (canonical OR expires_at IS NULL);
 RETURN OLD;
END;
$$;

COMMENT ON TABLE name_claims IS 'Names by key, per tenant: an account''s username (canonical); its former name, reserved until expires_at; a deleted account''s name, reserved until expires_at, 90 days after the deletion; a pending sign-up''s, held until expires_at by the account it becomes';

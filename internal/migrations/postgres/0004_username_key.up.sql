-- A username keeps its spelling. Name claims are keyed by naming.Key, which
-- AuthKit computes and passes in: the database never folds a name. key holds
-- no character the fold rewrites; name is the claim's spelling.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- users.username is the spelling, text: a change of case is a change. The
-- triggers naming the column are rebuilt around the type change.
DROP TRIGGER users_name_claim ON users;
DROP TRIGGER users_profile_updated ON users;
DROP TRIGGER users_provisioning_update ON users;
ALTER TABLE users ALTER COLUMN username TYPE text;
COMMENT ON COLUMN users.username IS 'As spelled; compared by its canonical claim''s key';
CREATE TRIGGER users_profile_updated
  BEFORE UPDATE OF email, email_verified, username, deleted_at, banned_at, banned_until ON users
  FOR EACH ROW
  WHEN (ROW(OLD.email, OLD.email_verified, OLD.username, OLD.deleted_at, OLD.banned_at, OLD.banned_until)
        IS DISTINCT FROM ROW(NEW.email, NEW.email_verified, NEW.username, NEW.deleted_at, NEW.banned_at, NEW.banned_until))
  EXECUTE FUNCTION provisioning_touch_profile();
CREATE TRIGGER users_provisioning_update
  AFTER UPDATE OF email, email_verified, username, deleted_at, banned_at, banned_until ON users
  FOR EACH ROW
  WHEN (ROW(OLD.email, OLD.email_verified, OLD.username, OLD.deleted_at, OLD.banned_at, OLD.banned_until)
        IS DISTINCT FROM ROW(NEW.email, NEW.email_verified, NEW.username, NEW.deleted_at, NEW.banned_at, NEW.banned_until))
  EXECUTE FUNCTION provisioning_record_change();

ALTER TABLE name_claims DROP CONSTRAINT name_claims_name_check;
ALTER TABLE name_claims RENAME COLUMN name TO key;
ALTER TABLE name_claims ADD COLUMN name text;
CREATE OR REPLACE FUNCTION enforce_name_claim_tenant() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE claim name_claims%ROWTYPE; owner_tenant uuid;
BEGIN
 SELECT * INTO claim FROM name_claims WHERE tenant_id=NEW.tenant_id AND key=NEW.key;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT tenant_id INTO owner_tenant FROM users WHERE id=claim.owner_id;
 IF (FOUND AND owner_tenant<>claim.tenant_id) OR (NOT FOUND AND claim.canonical) THEN
  RAISE EXCEPTION 'name claim owner must belong to its tenant' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$$;

-- The rewrite checks claim owners as it goes, so the table takes its new
-- constraints with no check pending.
SET CONSTRAINTS name_claims_tenant_owner IMMEDIATE;
UPDATE name_claims c SET name = COALESCE((SELECT u.username::text FROM users u WHERE u.id = c.owner_id AND c.canonical), c.key);

-- The existing lowercase keys, folded as naming.Key folds them when this
-- migration was written. Two accounts whose names now share a key are
-- refused: renaming one is the operator's choice.
DO $$
DECLARE clash text;
BEGIN
 SELECT string_agg(format('%s (%s)', k, names), '; ' ORDER BY k) INTO clash FROM (
  SELECT replace(translate(key, '01i', 'oll'), 'm', 'rn') AS k, string_agg(name, ', ' ORDER BY name) AS names
  FROM name_claims WHERE canonical GROUP BY tenant_id, 1 HAVING count(*) > 1 LIMIT 50) c;
 IF clash IS NOT NULL THEN
  RAISE EXCEPTION 'accounts hold usernames that now share a key; rename all but one of each, then upgrade: %', clash USING ERRCODE = '23505';
 END IF;
END $$;
-- Any other collision is a reservation: the strongest claim keeps the key
-- (an account's name, else the longest-lived reservation).
DELETE FROM name_claims c USING (
 SELECT tenant_id, key, row_number() OVER (
  PARTITION BY tenant_id, replace(translate(key, '01i', 'oll'), 'm', 'rn')
  ORDER BY canonical DESC, expires_at DESC NULLS FIRST, key) AS rank
 FROM name_claims) r
WHERE c.tenant_id = r.tenant_id AND c.key = r.key AND r.rank > 1;
UPDATE name_claims SET key = replace(translate(key, '01i', 'oll'), 'm', 'rn');
SET CONSTRAINTS name_claims_tenant_owner DEFERRED;

ALTER TABLE name_claims ALTER COLUMN name SET NOT NULL,
 ADD CONSTRAINT name_claims_name_check CHECK (name <> ''),
 ADD CONSTRAINT name_claims_key_check CHECK (key <> '' AND key !~ '[A-Z01im]');
COMMENT ON COLUMN name_claims.key IS 'naming.Key of the name: what names are compared by';
COMMENT ON COLUMN name_claims.name IS 'The name as spelled; a canonical claim''s is its account''s username';

-- ListUsers' search matches within keys.
CREATE INDEX name_claims_key_trgm_idx ON name_claims USING gin (key public.gin_trgm_ops) WHERE canonical;

DROP FUNCTION lock_name_claims(uuid, text[]);
CREATE FUNCTION lock_name_claims(tenant uuid, keys text[]) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE stripe integer;
BEGIN
 IF tenant IS NULL THEN RAISE EXCEPTION 'tenant required' USING ERRCODE='23502'; END IF;
 FOR stripe IN SELECT DISTINCT (hashtextextended(tenant::text || ':user::' || k,631335) & 255)::integer
  FROM unnest(keys) AS k WHERE COALESCE(k,'')<>'' ORDER BY 1
 LOOP
  PERFORM pg_advisory_xact_lock(631335,stripe);
 END LOOP;
END;
$$;

-- Claims claim_key for owner, spelled spelling: a new claim, the owner's own
-- (a respelling, or a former name taken back), or an expired reservation.
DROP FUNCTION claim_canonical_name(uuid, text, uuid, timestamptz);
CREATE FUNCTION claim_canonical_name(tenant uuid, claim_key text, spelling text, owner uuid, at_time timestamptz) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF COALESCE(claim_key, '') = '' THEN RETURN; END IF;
 PERFORM lock_name_claims(tenant, ARRAY[claim_key]);
 INSERT INTO name_claims(tenant_id,key,name,owner_id,canonical)
 VALUES (tenant,claim_key,spelling,owner,true)
 ON CONFLICT(tenant_id,key) DO UPDATE
 SET owner_id=EXCLUDED.owner_id, name=EXCLUDED.name, canonical=true, expires_at=NULL
 WHERE name_claims.owner_id=owner OR (NOT name_claims.canonical AND name_claims.expires_at<=at_time);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'name is unavailable' USING ERRCODE='23505', CONSTRAINT='name_claims_pkey';
 END IF;
END;
$$;

-- An account's id and tenant never change; a purged account's name stays
-- reserved for good.
DROP FUNCTION enforce_canonical_name_claim();
CREATE FUNCTION retire_account_names() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id THEN
   RAISE EXCEPTION 'account and tenant identity are immutable' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 UPDATE name_claims SET canonical=false, expires_at=NULL WHERE tenant_id=OLD.tenant_id AND owner_id=OLD.id AND canonical;
 RETURN OLD;
END;
$$;
CREATE TRIGGER users_name_claim AFTER UPDATE OF id,tenant_id OR DELETE ON users
 FOR EACH ROW EXECUTE FUNCTION retire_account_names();

-- At commit, an account's username is its canonical claim's spelling: a
-- writer claims the key and sets the username in either order.
CREATE FUNCTION require_username_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE spelling text;
BEGIN
 SELECT username::text INTO spelling FROM users WHERE id=NEW.id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF spelling IS NULL THEN
  IF TG_OP='UPDATE' AND OLD.username IS NOT NULL THEN
   RAISE EXCEPTION 'a username is renamed, never removed' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM name_claims WHERE tenant_id=NEW.tenant_id AND owner_id=NEW.id AND canonical AND name=spelling) THEN
  RAISE EXCEPTION 'username % has no canonical name claim spelled so', spelling USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER users_username_claim AFTER INSERT OR UPDATE OF username ON users
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_username_claim();

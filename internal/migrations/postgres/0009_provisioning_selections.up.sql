-- A selected SCIM target (ProvisioningTarget.Selected) receives only the
-- accounts the host selects for it (Client.ProvisionUsers), not every account
-- of its tenant. Selecting or deselecting an account records a change, as
-- the users triggers do: a deselected account the target holds is deleted
-- there.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

ALTER TABLE provisioning_targets ADD COLUMN selected boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN provisioning_targets.selected IS
  'The target receives only the accounts in provisioning_selections; false: every account of its tenant. Fixed under the target''s name.';

CREATE TABLE provisioning_selections (
  issuer text NOT NULL,
  target text NOT NULL,
  user_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, target, user_id),
  CONSTRAINT provisioning_selections_target_fk FOREIGN KEY (issuer, target, tenant_id)
    REFERENCES provisioning_targets(issuer, name, tenant_id) ON DELETE CASCADE,
  CONSTRAINT provisioning_selections_user_fk FOREIGN KEY (tenant_id, user_id)
    REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX provisioning_selections_user_idx ON provisioning_selections (user_id);
COMMENT ON TABLE provisioning_selections IS
  'The accounts each selected SCIM target receives; a purged account leaves it.';

-- A change to what a SCIM User shows reaches every target of its tenant
-- that sends every account, and each selected one that holds it.
CREATE OR REPLACE FUNCTION provisioning_record_change() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE owner uuid; subject_id uuid; recorded record;
BEGIN
 IF TG_OP='DELETE' THEN owner:=OLD.tenant_id; subject_id:=OLD.id;
 ELSE owner:=NEW.tenant_id; subject_id:=NEW.id; END IF;
 FOR recorded IN
  INSERT INTO provisioning_changes(issuer,target,user_id,tenant_id)
  SELECT t.issuer,t.name,subject_id,t.tenant_id FROM provisioning_targets t
  WHERE t.tenant_id=owner AND (NOT t.selected OR EXISTS (
    SELECT 1 FROM provisioning_selections s WHERE s.issuer=t.issuer AND s.target=t.name AND s.user_id=subject_id))
  RETURNING issuer,target
 LOOP
  PERFORM pg_notify('authkit_provisioning',
   json_build_object('schema',TG_TABLE_SCHEMA,'issuer',recorded.issuer,'target',recorded.target)::text);
 END LOOP;
 RETURN NULL;
END;
$$;

-- Selecting an account sends it; deselecting it, or its purge, deletes it
-- at the target. A target being deleted takes its selections with it and
-- records nothing.
CREATE FUNCTION provisioning_record_selection() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE s record; recorded record;
BEGIN
 IF TG_OP='DELETE' THEN s:=OLD; ELSE s:=NEW; END IF;
 FOR recorded IN
  INSERT INTO provisioning_changes(issuer,target,user_id,tenant_id)
  SELECT t.issuer,t.name,s.user_id,t.tenant_id FROM provisioning_targets t
  WHERE t.issuer=s.issuer AND t.name=s.target
  RETURNING issuer,target
 LOOP
  PERFORM pg_notify('authkit_provisioning',
   json_build_object('schema',TG_TABLE_SCHEMA,'issuer',recorded.issuer,'target',recorded.target)::text);
 END LOOP;
 RETURN NULL;
END;
$$;
CREATE TRIGGER provisioning_selections_change
  AFTER INSERT OR DELETE ON provisioning_selections
  FOR EACH ROW EXECUTE FUNCTION provisioning_record_selection();

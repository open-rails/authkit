-- Schema and SQL performance hardening (#517): decouple last_login writes from
-- the heavily indexed users table, add missing operational and keyset indexes,
-- align tenant-scoped user_providers indexes, drop redundant constraints and
-- dead SCIM reconciliation columns, tune high-churn tables, and harden
-- eventlog_flush and guard_tenant_name.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- Bind function lookups to migratekit's target schema, matching 0001_schema.
SELECT set_config('search_path', format('%I, public, pg_temp', current_schema()), true);

-- 1. Decouple last_login writes from users. The nullable users.last_login
-- column stays untouched and unindexed for rolling-deploy compatibility while
-- all sign-in writes go solely to user_login_state.
CREATE TABLE user_login_state (
  user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL,
  last_login timestamptz NOT NULL
) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02);
CREATE INDEX user_login_state_tenant_last_login_idx
  ON user_login_state (tenant_id, last_login DESC, user_id DESC);
COMMENT ON TABLE user_login_state IS
  'Last sign-in timestamp per account, kept off the heavily indexed users table.';

INSERT INTO user_login_state (user_id, tenant_id, last_login)
SELECT id, tenant_id, last_login FROM users WHERE last_login IS NOT NULL
ON CONFLICT (user_id) DO UPDATE
SET last_login = GREATEST(user_login_state.last_login, EXCLUDED.last_login);

DROP INDEX IF EXISTS users_admin_tenant_last_login_idx;
DROP INDEX IF EXISTS users_admin_last_login_idx;

CREATE FUNCTION users_with_login_state() RETURNS SETOF users
LANGUAGE sql STABLE
BEGIN ATOMIC
  SELECT u.id, u.email, u.username, u.email_verified, u.phone_number, u.phone_verified,
         u.banned_at, u.banned_until, u.ban_reason, u.banned_by, u.deleted_at,
         u.created_at, u.updated_at, COALESCE(ls.last_login, u.last_login),
         u.preferred_language, u.last_renamed_at, u.credential_version,
         u.public_metadata, u.profile_updated_at, u.tenant_id, u.mfa_required,
         u.banned, u.imported_at
  FROM users u
  LEFT JOIN user_login_state ls ON ls.user_id = u.id;
END;

-- 2. Drop redundant username unique index (enforced by name_claims) and add or
-- refine operational, keyset-pagination, and tenant-scoped provider indexes.
DROP INDEX users_tenant_username_uidx;

DROP INDEX IF EXISTS group_user_roles_group_idx;
CREATE INDEX group_user_roles_group_idx
  ON group_user_roles (permission_group_id, role);

CREATE INDEX provisioning_targets_tenant_idx
  ON provisioning_targets (tenant_id);

CREATE INDEX account_deletion_deliveries_deletion_idx
  ON account_deletion_deliveries (deletion_id);

CREATE INDEX account_deletion_deliveries_pending_issuer_idx
  ON account_deletion_deliveries (issuer, id)
  WHERE completed_at IS NULL;

DROP INDEX account_registration_invites_tenant_email_idx;
CREATE INDEX account_registration_invites_group_email_pending_idx
  ON account_registration_invites (permission_group_id, email)
  WHERE consumed_at IS NULL AND revoked_at IS NULL;

DROP INDEX api_keys_group_idx;
CREATE INDEX api_keys_group_idx
  ON api_keys (permission_group_id, id DESC);

DROP INDEX remote_applications_group_idx;
CREATE INDEX remote_applications_group_idx
  ON remote_applications (permission_group_id, id DESC);

DROP INDEX group_invite_links_group_idx;
CREATE INDEX group_invite_links_group_idx
  ON group_invite_links (permission_group_id, id DESC);

DROP INDEX account_registration_invites_group_idx;
CREATE INDEX account_registration_invites_group_idx
  ON account_registration_invites (permission_group_id, id DESC);

DROP INDEX user_providers_subject_idx;
CREATE INDEX user_providers_subject_idx
  ON user_providers (tenant_id, subject);

DROP INDEX user_providers_email_lower_idx;
CREATE INDEX user_providers_email_lower_idx
  ON user_providers (tenant_id, lower(email_at_provider));

DROP INDEX user_providers_username_lower_idx;
CREATE INDEX user_providers_username_lower_idx
  ON user_providers (tenant_id, lower(profile->>'username'));

-- 3. Drop redundant FKs superseded by the composite tenant FKs on the same
-- tables.
DO $$
DECLARE c record;
BEGIN
  FOR c IN
    SELECT conrelid::regclass AS tbl, conname
    FROM pg_constraint
    WHERE connamespace = current_schema()::regnamespace
      AND contype = 'f'
      AND (
        (conrelid = 'user_providers'::regclass AND array_length(conkey, 1) = 1
         AND conkey[1] = (SELECT attnum FROM pg_attribute WHERE attrelid = 'user_providers'::regclass AND attname = 'user_id'))
        OR (conrelid = 'provisioning_changes'::regclass AND array_length(conkey, 1) = 2
            AND conname <> 'provisioning_changes_tenant_fk')
        OR (conrelid = 'provisioning_resources'::regclass AND array_length(conkey, 1) = 2
            AND conname <> 'provisioning_resources_tenant_fk')
      )
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.tbl, c.conname);
  END LOOP;
END $$;

-- 4. Tune HOT fillfactor and autovacuum on high-churn tables.
ALTER TABLE ephemeral_kv SET (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE eventlog_pending SET (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE provisioning_changes SET (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE refresh_sessions SET (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02);

-- 5. Drop dead SCIM reconciliation columns.
ALTER TABLE provisioning_targets
  DROP COLUMN reconciled_at,
  DROP COLUMN reconcile_started_at,
  DROP COLUMN reconcile_next_index,
  DROP COLUMN reconcile_listed_at;
ALTER TABLE provisioning_resources
  DROP COLUMN seen_at;

-- 6. Short-circuit redundant per-row eventlog_flush invocations after the first
-- call has drained this transaction's eventlog_pending rows.
DO $migration$
BEGIN
 EXECUTE replace($helpers$
CREATE OR REPLACE FUNCTION "__authkit_eventlog_schema__".eventlog_flush() RETURNS trigger LANGUAGE plpgsql SET search_path TO pg_catalog,pg_temp AS $fn$
DECLARE
 s record; e record; next_position bigint; stamp timestamptz;
BEGIN
 IF NOT EXISTS (SELECT 1 FROM "__authkit_eventlog_schema__".eventlog_pending WHERE transaction_id=pg_current_xact_id()) THEN
  RETURN NULL;
 END IF;
 -- Every scope touched by this transaction is known before taking any locks.
 FOR s IN SELECT DISTINCT source,scope FROM "__authkit_eventlog_schema__".eventlog_pending
          WHERE transaction_id=pg_current_xact_id() ORDER BY source,scope
 LOOP
  INSERT INTO "__authkit_eventlog_schema__".eventlog_streams(source,scope) VALUES(s.source,s.scope) ON CONFLICT DO NOTHING;
  PERFORM 1 FROM "__authkit_eventlog_schema__".eventlog_streams WHERE source=s.source AND scope=s.scope FOR UPDATE;
  -- Delivered at commit, so a LISTENing consumer reads when its stream has moved (version 2).
  PERFORM pg_notify(TG_TABLE_SCHEMA || '.eventlog', s.source || ' ' || s.scope);
 END LOOP;
 FOR e IN SELECT * FROM "__authkit_eventlog_schema__".eventlog_pending WHERE transaction_id=pg_current_xact_id() ORDER BY ordinal
 LOOP
  IF EXISTS(SELECT 1 FROM "__authkit_eventlog_schema__".eventlog_events WHERE source=e.source AND scope=e.scope AND id=e.id) THEN
   IF EXISTS(SELECT 1 FROM "__authkit_eventlog_schema__".eventlog_events WHERE source=e.source AND scope=e.scope AND id=e.id
     AND event_source=e.event_source AND event_type=e.event_type AND version=e.version
     AND occurred_at=e.occurred_at AND subject_type=e.subject_type AND subject_id=e.subject_id AND data=e.data) THEN
    CONTINUE;
   END IF;
   RAISE EXCEPTION 'event ID already records a different fact' USING ERRCODE='23505';
  END IF;
  UPDATE "__authkit_eventlog_schema__".eventlog_streams SET position=position+1,head_id=coalesce(e.boundary,e.id),
   recorded_at=greatest(recorded_at,clock_timestamp())
   WHERE source=e.source AND scope=e.scope RETURNING position,recorded_at INTO next_position,stamp;
  INSERT INTO "__authkit_eventlog_schema__".eventlog_events(source,scope,position,id,boundary,event_source,event_type,version,occurred_at,recorded_at,subject_type,subject_id,data)
   VALUES(e.source,e.scope,next_position,e.id,coalesce(e.boundary,e.id),e.event_source,e.event_type,e.version,e.occurred_at,stamp,e.subject_type,e.subject_id,e.data);
 END LOOP;
 DELETE FROM "__authkit_eventlog_schema__".eventlog_pending WHERE transaction_id=pg_current_xact_id();
 RETURN NULL;
END $fn$;
$helpers$, '"__authkit_eventlog_schema__"', quote_ident(current_schema()));
END
$migration$;

-- 7. Scope tenant slug advisory locks by current_schema() so multiple AuthKit
-- schemas in one PostgreSQL database do not contend on tenant names.
CREATE OR REPLACE FUNCTION guard_tenant_name() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.slug = NEW.slug THEN
      RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(current_schema() || ':tenant-slug:' || least(OLD.slug, NEW.slug), 471));
    PERFORM pg_advisory_xact_lock(hashtextextended(current_schema() || ':tenant-slug:' || greatest(OLD.slug, NEW.slug), 471));
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended(current_schema() || ':tenant-slug:' || NEW.slug, 471));
  END IF;
  DELETE FROM tenant_slug_aliases
   WHERE slug = NEW.slug AND (tenant_id = NEW.id OR expires_at <= now());
  IF EXISTS (SELECT 1 FROM tenant_slug_aliases WHERE slug = NEW.slug) THEN
    RAISE EXCEPTION 'tenant name % is another tenant''s former name', NEW.slug
      USING ERRCODE = '23505', CONSTRAINT = 'tenant_slug_aliases_pkey';
  END IF;
  RETURN NEW;
END;
$$;

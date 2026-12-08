-- Index group OAuth client redirect origins for token-endpoint CORS lookups
-- and remote_users search columns for pg_trgm substring queries.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- Bind function lookups to migratekit's target schema, matching 0001_schema.
SELECT set_config('search_path', format('%I, public, pg_temp', current_schema()), true);

-- 1. Materialize distinct scheme://host[:port] origins from
-- group_oauth_clients.redirect_uris so GroupOAuthClientRedirectOrigin probes
-- a partial GIN index instead of scanning and unnesting every client row.
ALTER TABLE group_oauth_clients
  ADD COLUMN redirect_origins text[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN group_oauth_clients.redirect_origins IS
  'Distinct scheme://host[:port] origins derived from redirect_uris for indexed CORS checks.';

CREATE FUNCTION group_oauth_client_sync_redirect_origins() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.redirect_origins := COALESCE(
    (SELECT array_agg(DISTINCT origin ORDER BY origin)
     FROM (
       SELECT substring(uri FROM '^[^/?#]+://[^/?#]+') AS origin
       FROM unnest(NEW.redirect_uris) AS uri
     ) origins
     WHERE origin IS NOT NULL),
    '{}'::text[]
  );
  RETURN NEW;
END;
$$;

CREATE TRIGGER group_oauth_clients_redirect_origins
  BEFORE INSERT OR UPDATE OF redirect_uris ON group_oauth_clients
  FOR EACH ROW
  EXECUTE FUNCTION group_oauth_client_sync_redirect_origins();

UPDATE group_oauth_clients
SET redirect_origins = COALESCE(
  (SELECT array_agg(DISTINCT origin ORDER BY origin)
   FROM (
     SELECT substring(uri FROM '^[^/?#]+://[^/?#]+') AS origin
     FROM unnest(redirect_uris) AS uri
   ) origins
   WHERE origin IS NOT NULL),
  '{}'::text[]
);

CREATE INDEX IF NOT EXISTS group_oauth_clients_redirect_origins_idx
  ON group_oauth_clients USING gin (redirect_origins)
  WHERE disabled_at IS NULL;

-- 2. Index active remote_users search fields with pg_trgm so RemoteUsersSearch
-- avoids scanning every row in a group/issuer directory across 6 ILIKE clauses.
CREATE INDEX IF NOT EXISTS remote_users_search_trgm_idx
  ON remote_users USING gin (
    user_name public.gin_trgm_ops,
    email public.gin_trgm_ops,
    display_name public.gin_trgm_ops,
    name_formatted public.gin_trgm_ops,
    given_name public.gin_trgm_ops,
    family_name public.gin_trgm_ops
  )
  WHERE active;

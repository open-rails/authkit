-- Name claims lock at two levels. A single claim (a sign-up, a new account, a
-- rename) shares its tenant's lock and takes each of its keys' own; an import
-- takes its tenant's lock alone. An import then holds one lock however many
-- names it carries and waits only for its own tenant's claims, and claims of
-- different names never wait on each other. Locks are scoped by schema and
-- tenant: no other tenant or AuthKit schema in the database shares one.
-- Order: the authority lock, account rows, the tenant's lock, then keys in
-- lock order. No account row is locked after a tenant's lock.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

-- The tenant's lock, or with key that key's own.
CREATE FUNCTION name_claim_lock(tenant uuid, key text) RETURNS bigint
LANGUAGE sql STABLE SET search_path FROM CURRENT AS $$
 SELECT hashtextextended(current_schema() || ':names:' || tenant::text || COALESCE(':' || key, ''), 631335)
$$;

CREATE OR REPLACE FUNCTION lock_name_claims(tenant uuid, keys text[]) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE lock_id bigint;
BEGIN
 IF tenant IS NULL THEN RAISE EXCEPTION 'tenant required' USING ERRCODE='23502'; END IF;
 PERFORM pg_advisory_xact_lock_shared(name_claim_lock(tenant, NULL));
 FOR lock_id IN SELECT DISTINCT name_claim_lock(tenant, k) FROM unnest(keys) AS k WHERE COALESCE(k,'')<>'' ORDER BY 1
 LOOP
  PERFORM pg_advisory_xact_lock(lock_id);
 END LOOP;
END;
$$;

-- Every name of the tenant: an import's lock.
CREATE FUNCTION lock_all_name_claims(tenant uuid) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF tenant IS NULL THEN RAISE EXCEPTION 'tenant required' USING ERRCODE='23502'; END IF;
 PERFORM pg_advisory_xact_lock(name_claim_lock(tenant, NULL));
END;
$$;

COMMENT ON TABLE name_claims IS 'Names by key, per tenant: an account''s username (canonical); its former name, reserved until expires_at; a purged account''s name, reserved for good; a pending sign-up''s, held until expires_at by the account it becomes';

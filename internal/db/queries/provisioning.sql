-- SCIM provisioning (Config.Provisioning): targets, the outbox the users
-- triggers write, and what each target holds.

-- name: ProvisioningTargetRegister :one
INSERT INTO provisioning_targets (issuer, name, tenant_id, selected) VALUES (sqlc.arg(issuer), sqlc.arg(name),sqlc.arg(tenant_id), sqlc.arg(selected))
ON CONFLICT (issuer,name) DO UPDATE SET name=EXCLUDED.name
WHERE provisioning_targets.tenant_id=EXCLUDED.tenant_id AND provisioning_targets.selected=EXCLUDED.selected
RETURNING tenant_id::text;

-- name: ProvisioningTargetsPrune :many
-- The issuer's targets no longer configured, deleted with their outbox.
DELETE FROM provisioning_targets
WHERE issuer = sqlc.arg(issuer) AND NOT (name = ANY(sqlc.arg(names)::text[]))
RETURNING name;

-- name: ProvisioningTarget :one
SELECT * FROM provisioning_targets WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningTargetStatuses :many
SELECT t.name, t.synced_at, t.reconciled_at, t.last_success_at, t.failing_since, t.last_error,
       (SELECT count(DISTINCT c.user_id) FROM provisioning_changes c WHERE c.issuer = t.issuer AND c.target = t.name)::bigint AS backlog
FROM provisioning_targets t
WHERE t.issuer = sqlc.arg(issuer) AND t.name = ANY(sqlc.arg(names)::text[])
ORDER BY t.name;

-- name: ProvisioningSyncPage :many
-- The initial sync's next page: every account the target receives after
-- sync_after, in id order.
INSERT INTO provisioning_changes (issuer, target, user_id, tenant_id)
SELECT sqlc.arg(issuer)::text, sqlc.arg(target)::text, u.id,u.tenant_id FROM users u
JOIN provisioning_targets t ON t.issuer=sqlc.arg(issuer) AND t.name=sqlc.arg(target) AND t.tenant_id=u.tenant_id
WHERE (NOT t.selected OR EXISTS (SELECT 1 FROM provisioning_selections s WHERE s.issuer=t.issuer AND s.target=t.name AND s.user_id=u.id))
AND (sqlc.narg(after)::uuid IS NULL OR u.id > sqlc.narg(after)::uuid)
ORDER BY u.id
LIMIT sqlc.arg(page_size)
RETURNING user_id;

-- name: ProvisioningSyncAdvance :exec
UPDATE provisioning_targets SET sync_after = sqlc.arg(after)::uuid
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningSyncDone :exec
UPDATE provisioning_targets SET synced_at = statement_timestamp(), reconciled_at = statement_timestamp()
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningDueWindow :many
-- The oldest due changes: one batch's users.
SELECT user_id FROM provisioning_changes
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND due_at <= sqlc.arg(as_of)
ORDER BY due_at, id
LIMIT sqlc.arg(max_rows);

-- name: ProvisioningNextDue :one
-- When the target's earliest pending change is due. No row: none pending.
SELECT due_at FROM provisioning_changes
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target)
ORDER BY due_at
LIMIT 1;

-- name: ProvisioningPendingThrough :many
-- Each user's newest due change: what sending its state now covers.
SELECT user_id, max(id)::bigint AS through
FROM provisioning_changes
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = ANY(sqlc.arg(users)::uuid[])
  AND due_at <= sqlc.arg(as_of)
GROUP BY user_id;

-- name: ProvisioningAccept :exec
-- The target accepted these users' state: their changes up to through are
-- delivered, retries waiting out a backoff included; a change scheduled for
-- later (a ban's end) stays.
DELETE FROM provisioning_changes c
USING unnest(sqlc.arg(users)::uuid[], sqlc.arg(throughs)::bigint[]) AS a(user_id, through)
WHERE c.issuer = sqlc.arg(issuer) AND c.target = sqlc.arg(target)
  AND c.user_id = a.user_id AND c.id <= a.through AND (c.due_at <= sqlc.arg(as_of) OR c.attempts > 0);

-- name: ProvisioningRetry :exec
-- The target refused a user's state: retry it after a backoff doubling from
-- base_seconds up to max_seconds.
UPDATE provisioning_changes
SET attempts = attempts + 1, last_error = sqlc.arg(last_error),
    due_at = sqlc.arg(as_of)::timestamptz + make_interval(secs => least(sqlc.arg(base_seconds)::float8 * power(2, least(attempts, 30)), sqlc.arg(max_seconds)::float8))
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = sqlc.arg(user_id)
  AND id <= sqlc.arg(through) AND due_at <= sqlc.arg(as_of);

-- name: ProvisioningSchedule :exec
-- A change due at due_at (a temporary ban's end), unless one is queued.
INSERT INTO provisioning_changes (issuer, target, user_id, due_at, tenant_id)
SELECT sqlc.arg(issuer), sqlc.arg(target), sqlc.arg(user_id), sqlc.arg(due_at),t.tenant_id
FROM provisioning_targets t
WHERE t.issuer=sqlc.arg(issuer) AND t.name=sqlc.arg(target) AND NOT EXISTS (
  SELECT 1 FROM provisioning_changes
  WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = sqlc.arg(user_id) AND due_at = sqlc.arg(due_at)
);

-- name: ProvisioningEnqueue :exec
INSERT INTO provisioning_changes (issuer, target, user_id, tenant_id)
SELECT sqlc.arg(issuer)::text, sqlc.arg(target)::text, u,t.tenant_id FROM unnest(sqlc.arg(users)::uuid[]) AS u
CROSS JOIN provisioning_targets t WHERE t.issuer=sqlc.arg(issuer) AND t.name=sqlc.arg(target);

-- name: ProvisioningResources :many
SELECT * FROM provisioning_resources
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = ANY(sqlc.arg(users)::uuid[]);

-- name: ProvisioningResourceUpsert :exec
INSERT INTO provisioning_resources (issuer, target, user_id, remote_id, state_digest,tenant_id)
SELECT sqlc.arg(issuer), sqlc.arg(target), sqlc.arg(user_id), sqlc.arg(remote_id), sqlc.arg(state_digest),t.tenant_id
FROM provisioning_targets t WHERE t.issuer=sqlc.arg(issuer) AND t.name=sqlc.arg(target)
ON CONFLICT (issuer, target, user_id) DO UPDATE
SET remote_id = EXCLUDED.remote_id, state_digest = EXCLUDED.state_digest, synced_at = statement_timestamp();

-- name: ProvisioningResourceDelete :exec
DELETE FROM provisioning_resources
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = sqlc.arg(user_id);

-- name: ProvisioningResourcesSeen :exec
-- Reconciliation found these resources at the target; an empty digest makes
-- the next batch replace a drifted one.
INSERT INTO provisioning_resources (issuer, target, user_id, remote_id, state_digest, seen_at, tenant_id)
SELECT sqlc.arg(issuer)::text, sqlc.arg(target)::text, s.user_id, s.remote_id, s.state_digest, sqlc.arg(as_of)::timestamptz,t.tenant_id
FROM unnest(sqlc.arg(users)::uuid[], sqlc.arg(remote_ids)::text[], sqlc.arg(digests)::text[]) AS s(user_id, remote_id, state_digest)
CROSS JOIN provisioning_targets t WHERE t.issuer=sqlc.arg(issuer) AND t.name=sqlc.arg(target)
ON CONFLICT (issuer, target, user_id) DO UPDATE
SET seen_at = EXCLUDED.seen_at, remote_id = EXCLUDED.remote_id, state_digest = EXCLUDED.state_digest;

-- name: ProvisioningReconcileBegin :exec
UPDATE provisioning_targets
SET reconcile_started_at = sqlc.arg(as_of), reconcile_next_index = 1, reconcile_listed_at = NULL
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningReconcileAdvance :exec
UPDATE provisioning_targets SET reconcile_next_index = sqlc.arg(next_index)
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningReconcileListed :exec
UPDATE provisioning_targets SET reconcile_listed_at = statement_timestamp()
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningUnseen :many
-- Resources the reconciliation's listing did not show, older than it: each
-- is asked for by its id, keyset-paged after after.
SELECT user_id, remote_id FROM provisioning_resources
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target)
  AND (sqlc.narg(after)::uuid IS NULL OR user_id > sqlc.narg(after)::uuid)
  AND (seen_at IS NULL OR seen_at < sqlc.arg(as_of)) AND synced_at < sqlc.arg(as_of)
ORDER BY user_id
LIMIT sqlc.arg(max_rows);

-- name: ProvisioningReconcileUnlinked :many
-- One keyset-paged batch of accounts the target receives but holds no resource
-- for, and none is pending for.
INSERT INTO provisioning_changes (issuer, target, user_id, tenant_id)
SELECT sqlc.arg(issuer)::text, sqlc.arg(target)::text, u.id, u.tenant_id FROM users u
JOIN provisioning_targets t ON t.issuer = sqlc.arg(issuer) AND t.name = sqlc.arg(target) AND t.tenant_id = u.tenant_id
WHERE (NOT t.selected OR EXISTS (SELECT 1 FROM provisioning_selections s WHERE s.issuer = t.issuer AND s.target = t.name AND s.user_id = u.id))
  AND (sqlc.narg(after)::uuid IS NULL OR u.id > sqlc.narg(after)::uuid)
  AND NOT EXISTS (SELECT 1 FROM provisioning_resources r WHERE r.issuer = sqlc.arg(issuer) AND r.target = sqlc.arg(target) AND r.user_id = u.id)
  AND NOT EXISTS (SELECT 1 FROM provisioning_changes c WHERE c.issuer = sqlc.arg(issuer) AND c.target = sqlc.arg(target) AND c.user_id = u.id)
ORDER BY u.id
LIMIT sqlc.arg(page_size)
RETURNING user_id;

-- name: ProvisioningReconciled :exec
UPDATE provisioning_targets
SET reconciled_at = sqlc.arg(as_of), reconcile_started_at = NULL, reconcile_next_index = NULL, reconcile_listed_at = NULL
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningTargetFailed :exec
-- The target could not be reached, or refused a batch: nothing was sent,
-- and the next run waits until retry_at.
UPDATE provisioning_targets
SET failures = failures + 1, failing_since = COALESCE(failing_since, statement_timestamp()),
    retry_at = sqlc.arg(retry_at), last_error = sqlc.arg(last_error)
WHERE issuer = sqlc.arg(issuer) AND name = sqlc.arg(name);

-- name: ProvisioningTargetRan :exec
-- A run reached the target. Clean: it accepted everything sent. The target
-- stays failing while any user's change waits for a retry.
WITH status AS MATERIALIZED (
  SELECT (sqlc.arg(clean)::boolean AND NOT EXISTS (
    SELECT 1 FROM provisioning_changes c
    WHERE c.issuer = sqlc.arg(issuer) AND c.target = sqlc.arg(name) AND c.attempts > 0
  )) AS clear
)
UPDATE provisioning_targets t
SET failures = 0, retry_at = NULL,
    last_success_at = CASE WHEN sqlc.arg(clean)::boolean THEN statement_timestamp() ELSE t.last_success_at END,
    failing_since = CASE WHEN status.clear THEN NULL ELSE COALESCE(t.failing_since, statement_timestamp()) END,
    last_error = CASE WHEN status.clear THEN NULL ELSE COALESCE(sqlc.narg(last_error), t.last_error) END
FROM status
WHERE t.issuer = sqlc.arg(issuer) AND t.name = sqlc.arg(name);

-- name: ProvisioningSelect :exec
-- Selects the target's tenant's accounts among users for a selected target;
-- an account of another tenant, unknown or selected already is skipped.
INSERT INTO provisioning_selections (issuer, target, user_id, tenant_id)
SELECT t.issuer, t.name, u.id, t.tenant_id FROM provisioning_targets t
JOIN users u ON u.tenant_id = t.tenant_id
WHERE t.issuer = sqlc.arg(issuer) AND t.name = sqlc.arg(target) AND t.selected AND u.id = ANY(sqlc.arg(users)::uuid[])
ON CONFLICT (issuer, target, user_id) DO NOTHING;

-- name: ProvisioningDeselect :exec
DELETE FROM provisioning_selections
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = ANY(sqlc.arg(users)::uuid[]);

-- name: ProvisioningSelected :many
-- Which of users the target is selected for.
SELECT user_id FROM provisioning_selections
WHERE issuer = sqlc.arg(issuer) AND target = sqlc.arg(target) AND user_id = ANY(sqlc.arg(users)::uuid[]);

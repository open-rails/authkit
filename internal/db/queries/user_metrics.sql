-- name: UserActivityMark :exec
-- The account was active on day; its tenant is its own.
INSERT INTO user_activity_days (tenant_id, day, user_id)
SELECT tenant_id, sqlc.arg(day)::date, id FROM users WHERE id = sqlc.arg(user_id)::uuid
ON CONFLICT DO NOTHING;

-- name: UserActivityPruneBatch :execrows
-- One bounded retention batch of the days before cutoff.
WITH old AS (
    SELECT tenant_id, day, user_id FROM user_activity_days
    WHERE day < sqlc.arg(cutoff)::date
    LIMIT sqlc.arg(batch_size)::bigint
    FOR UPDATE SKIP LOCKED
)
DELETE FROM user_activity_days a
USING old
WHERE a.tenant_id = old.tenant_id AND a.day = old.day AND a.user_id = old.user_id;

-- name: UserMetricsActive :many
SELECT day, count(*)::bigint AS accounts FROM user_activity_days
WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND day BETWEEN sqlc.arg(first)::date AND sqlc.arg(last)::date
GROUP BY day;

-- name: UserMetricsActiveWindow :one
-- Distinct accounts active from first through last, and their active days.
SELECT count(DISTINCT user_id)::bigint AS accounts, count(*)::bigint AS account_days FROM user_activity_days
WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND day BETWEEN sqlc.arg(first)::date AND sqlc.arg(last)::date;

-- name: UserMetricsRegistered :many
-- Accounts created here, by UTC day; imported ones are not registrations.
SELECT (created_at AT TIME ZONE 'UTC')::date AS day, count(*)::bigint AS accounts FROM users
WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND imported_at IS NULL
  AND created_at >= sqlc.arg(since)::timestamptz AND created_at < sqlc.arg(until)::timestamptz
GROUP BY 1;

-- name: UserMetricsImported :many
SELECT (imported_at AT TIME ZONE 'UTC')::date AS day, count(*)::bigint AS accounts FROM users
WHERE tenant_id = sqlc.arg(tenant_id)::uuid
  AND imported_at >= sqlc.arg(since)::timestamptz AND imported_at < sqlc.arg(until)::timestamptz
GROUP BY 1;

-- name: UserMetricsSignedIn :many
-- Distinct accounts that signed in here, by UTC day; imported history is not.
-- session_events.user_id is text: CASE casts only a uuid.
SELECT (e.occurred_at AT TIME ZONE 'UTC')::date AS day, count(DISTINCT u.id)::bigint AS accounts
FROM session_events e
JOIN users u ON u.id = CASE WHEN pg_input_is_valid(e.user_id, 'uuid') THEN e.user_id::uuid END
WHERE e.occurred_at >= sqlc.arg(since)::timestamptz AND e.occurred_at < sqlc.arg(until)::timestamptz
  AND e.event = 'session_created' AND e.import_id IS NULL AND u.tenant_id = sqlc.arg(tenant_id)::uuid
GROUP BY 1;

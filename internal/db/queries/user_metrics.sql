-- name: UserActivityMark :exec
-- The account was active on day; caller provides the account's tenant_id.
INSERT INTO user_activity_days (tenant_id, day, user_id)
VALUES (sqlc.arg(tenant_id)::uuid, sqlc.arg(day)::date, sqlc.arg(user_id)::uuid)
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

-- name: UserMetricsActivity :many
-- Daily active accounts over [first, last] plus 7-day and 30-day distinct
-- active totals ending on last, in one scan of user_activity_days.
-- The summary row has day IS NULL; daily rows have day IS NOT NULL.
WITH activity AS (
  SELECT day, user_id
  FROM user_activity_days
  WHERE tenant_id = sqlc.arg(tenant_id)::uuid
    AND day BETWEEN LEAST(sqlc.arg(first)::date, sqlc.arg(month_first)::date) AND sqlc.arg(last)::date
)
SELECT day,
       count(*)::bigint AS accounts,
       0::bigint AS weekly_active,
       0::bigint AS monthly_active,
       0::bigint AS monthly_account_days
FROM activity
WHERE day BETWEEN sqlc.arg(first)::date AND sqlc.arg(last)::date
GROUP BY day
UNION ALL
SELECT NULL::date AS day,
       0::bigint AS accounts,
       count(DISTINCT user_id) FILTER (WHERE day >= sqlc.arg(week_first)::date)::bigint AS weekly_active,
       count(DISTINCT user_id) FILTER (WHERE day >= sqlc.arg(month_first)::date)::bigint AS monthly_active,
       count(*) FILTER (WHERE day >= sqlc.arg(month_first)::date)::bigint AS monthly_account_days
FROM activity
WHERE day >= sqlc.arg(month_first)::date;

-- name: UserMetricsAccounts :many
-- Native registrations and imports by UTC day in one round trip, preserving
-- index-only scans on users_registered_created_idx and users_tenant_imported_idx.
SELECT day,
       COALESCE(sum(registered), 0)::bigint AS registered,
       COALESCE(sum(imported), 0)::bigint AS imported
FROM (
  SELECT (created_at AT TIME ZONE 'UTC')::date AS day, count(*)::bigint AS registered, 0::bigint AS imported
  FROM users
  WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND imported_at IS NULL
    AND created_at >= sqlc.arg(since)::timestamptz AND created_at < sqlc.arg(until)::timestamptz
  GROUP BY 1
  UNION ALL
  SELECT (imported_at AT TIME ZONE 'UTC')::date AS day, 0::bigint AS registered, count(*)::bigint AS imported
  FROM users
  WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND imported_at IS NOT NULL
    AND imported_at >= sqlc.arg(since)::timestamptz AND imported_at < sqlc.arg(until)::timestamptz
  GROUP BY 1
) combined
GROUP BY day;

-- name: UserMetricsSignedIn :many
-- Distinct accounts that signed in here, by UTC day; imported history is not.
-- session_events.user_id is text: CASE casts only a uuid.
SELECT (e.occurred_at AT TIME ZONE 'UTC')::date AS day, count(DISTINCT u.id)::bigint AS accounts
FROM session_events e
JOIN users u ON u.id = CASE WHEN pg_input_is_valid(e.user_id, 'uuid') THEN e.user_id::uuid END
WHERE e.occurred_at >= sqlc.arg(since)::timestamptz AND e.occurred_at < sqlc.arg(until)::timestamptz
  AND e.event = 'session_created' AND e.import_id IS NULL AND u.tenant_id = sqlc.arg(tenant_id)::uuid
GROUP BY 1;

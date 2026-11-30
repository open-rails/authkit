# Users overview

How a tenant's user base grows and how much of it comes back: registrations and active accounts per day.

## What is counted

Each figure is per tenant and per UTC date.

| Figure | Counts |
|---|---|
| `registered` | Accounts created that day: sign-ups, invitations, identity-provider sign-ups, `CreateUser`, setup. |
| `imported` | Accounts `ImportUsers` created that day, whatever creation time they carry. They are never registrations, so a legacy import is no sign-up spike. A merge onto an existing account changes neither figure. |
| `active` | Accounts that made an authenticated request, signed in or refreshed a session that day: daily active users (DAU). |
| `signed_in` | Accounts that signed in that day (a new session), a part of `active`. |
| `weekly_active`, `monthly_active` | Distinct accounts active in the 7 and 30 days ending on the range's last day (WAU, MAU). |
| `stickiness` | Those 30 days' average DAU divided by MAU, 0 to 1. |

Counts cover accounts that still exist: purging an account removes it from every day.

Days are UTC dates, not a tenant's local days: AuthKit keeps no time zone per tenant, and a UTC day is the same for every replica and reader.

## How activity is recorded

An authenticated request is one whose token AuthKit checks live: its own routes, `Client.Authenticator`, and the `verify` gates over the Client. A host that verifies tokens statelessly still has its users counted, through the session refresh every 15 minutes of use.

An account's first activity of a UTC day inserts one row into `user_activity_days`: the tenant, the day and the account, nothing else. The process then remembers the account for the rest of the day, so its later requests cost no write and no query. Each replica writes at most once per account per day, and the insert is idempotent. The maintenance sweep deletes rows after 400 days.

## Reading it

In Go, `Client.UserMetrics` reads the tenant the Client or the request selects:

```go
m, err := auth.UserMetrics(ctx, iam.UserMetricsQuery{From: from, To: to})
```

Over HTTP, `GET /auth/v1/admin/metrics/users?from=2026-11-01&to=2026-11-30` needs `root:users:read`, or `tenant:users:read` on the selected tenant. `to` defaults to today and `from` to 29 days before it; a range is at most 400 days, and a reversed or longer one, or a malformed date, is `invalid_request`.

```json
{
  "days": [{"date": "2026-11-30", "registered": 12, "imported": 0, "active": 431, "signed_in": 57}],
  "weekly_active": 1210,
  "monthly_active": 2875,
  "stickiness": 0.1421
}
```

## In the admin

auth-ui's `UsersAdmin` shows the overview at `basePath/overview`: headline tiles (registrations today, DAU, MAU, stickiness) and a daily chart over 7, 30, 90 or 365 days, with a table view. Each figure's info icon defines it.

A host's admin can show the same pieces on its own page, beside billing's tiles for example. `UsersOverviewTiles`, `UsersOverviewChart` and `UsersOverview` (both) take the admin components' props without routing, and need no console or router:

```tsx
import { UsersOverviewChart, UsersOverviewTiles } from "@openrails/auth-ui/admin"

<UsersOverviewTiles auth={auth} />
<UsersOverviewChart auth={auth} days={90} />
```

`auth` is the signed-in person's client, as for `UsersAdmin`; `baseUrl` and `tenantId` select another mount or tenant directory. The tiles are neutral cards that inherit the host's shadcn tokens, and the chart's columns take `--chart-1`. See [auth-ui's admin components](../auth-ui/README.md#users-overview).

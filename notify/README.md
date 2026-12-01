# Notification compatibility and AuthKit recipients

`github.com/open-rails/authkit/notify` exposes the shared User Intelligence notification types to existing AuthKit producers. The publisher contract and PostgreSQL storage live in `github.com/open-rails/user-intelligence/notify` and its `postgres` package.

AuthKit publishers validate canonical account UUIDs. AuthKit still binds the tenant, issuer, visibility, and identity permissions. The inbox continues using the existing database schema, migration ledger key, and notification identities.

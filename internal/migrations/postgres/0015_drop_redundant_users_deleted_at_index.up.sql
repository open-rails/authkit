-- Drop unused users_deleted_at_idx: ListUsers(status=deleted) uses
-- users_admin_tenant_deleted_idx and purge scheduling uses account_deletions_due_idx.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

DROP INDEX IF EXISTS users_deleted_at_idx;

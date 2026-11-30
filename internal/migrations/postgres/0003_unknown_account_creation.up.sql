-- An imported account whose source recorded no creation time keeps it
-- unknown; native accounts keep the default.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

ALTER TABLE users ALTER COLUMN created_at DROP NOT NULL;
COMMENT ON COLUMN users.created_at IS 'When the account was created. NULL = unknown: an imported account whose source recorded none.';

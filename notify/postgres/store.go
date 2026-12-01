// Package postgres exposes the CRM inbox store to AuthKit hosts.
package postgres

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5/pgxpool"
	crm "github.com/open-rails/user-intelligence/notify/postgres"
)

type Config = crm.Config
type Store = crm.Store

func New(pool *pgxpool.Pool, cfg Config) (*Store, error) {
	return crm.New(pool, cfg)
}

func Migrate(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	return crm.Migrate(ctx, pool, schema)
}

func MigrateDB(ctx context.Context, database *sql.DB, schema string) error {
	return crm.MigrateDB(ctx, database, schema)
}

func Validate(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	return crm.Validate(ctx, pool, schema)
}

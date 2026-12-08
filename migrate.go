package authkit

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit/config"
	"github.com/open-rails/authkit/internal/engine"
)

// ErrMigrationsRequired means New could not confirm the required database
// migrations. The underlying validation failure remains available to errors.Is
// and errors.As. Run Migrate explicitly before starting the application.
var ErrMigrationsRequired = engine.ErrMigrationsRequired

// MigrationOptions configure Migrate.
type MigrationOptions = config.MigrationOptions

// Migrate explicitly prepares AuthKit's and River's schemas without building
// an AuthKit runtime. It applies migrations even when SkipMigrations is true;
// that setting controls automatic application startup only. Its locks are
// session locks: pool reaches PostgreSQL directly, not through a transaction
// pooler.
func Migrate(ctx context.Context, pool *pgxpool.Pool, database DatabaseConfig, options ...MigrationOptions) error {
	return engine.Migrate(ctx, pool, database, options...)
}

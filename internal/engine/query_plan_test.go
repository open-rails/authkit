package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/open-rails/authkit/internal/db"
	internalmigrations "github.com/open-rails/authkit/internal/migrations/postgres"
	"github.com/open-rails/migratekit"
)

func TestRemainingQueryPlanMigrationAndQueries(t *testing.T) {
	chain, err := migratekit.LoadFromFS(internalmigrations.FS)
	if err != nil {
		t.Fatalf("LoadFromFS: %v", err)
	}
	idx := slices.IndexFunc(chain, func(m migratekit.Migration) bool {
		return m.Name == "0013_remaining_query_plan_indexes.up.sql"
	})
	if idx < 0 {
		t.Fatal("migration 0013_remaining_query_plan_indexes.up.sql not found")
	}
	mig := chain[idx]
	for _, want := range []string{
		"ADD COLUMN redirect_origins text[] NOT NULL DEFAULT '{}'",
		"CREATE FUNCTION group_oauth_client_sync_redirect_origins()",
		"CREATE TRIGGER group_oauth_clients_redirect_origins",
		"CREATE INDEX IF NOT EXISTS group_oauth_clients_redirect_origins_idx",
		"ON group_oauth_clients USING gin (redirect_origins)",
		"CREATE INDEX IF NOT EXISTS remote_users_search_trgm_idx",
		"user_name public.gin_trgm_ops",
		"email public.gin_trgm_ops",
		"display_name public.gin_trgm_ops",
		"name_formatted public.gin_trgm_ops",
		"given_name public.gin_trgm_ops",
		"family_name public.gin_trgm_ops",
	} {
		if !strings.Contains(mig.Content, want) {
			t.Fatalf("migration %s missing %q", mig.Name, want)
		}
	}

	// Verify sqlc model carries the materialized redirect_origins column.
	var client db.GroupOauthClient
	if client.RedirectOrigins != nil {
		t.Fatal("expected zero-value RedirectOrigins to be nil")
	}

	// Verify GroupOAuthClientRedirectOrigin probes redirect_origins instead of
	// unnesting redirect_uris via CROSS JOIN LATERAL.
	sqlBytes, err := os.ReadFile(filepath.Join("..", "db", "queries", "oauth_clients.sql"))
	if err != nil {
		t.Fatalf("read oauth_clients.sql: %v", err)
	}
	sqlText := string(sqlBytes)
	_, after, ok := strings.Cut(sqlText, "-- name: GroupOAuthClientRedirectOrigin :one")
	if !ok {
		t.Fatal("GroupOAuthClientRedirectOrigin query not found in oauth_clients.sql")
	}
	query, _, _ := strings.Cut(after, ";")
	if strings.Contains(query, "LATERAL") || strings.Contains(query, "unnest(") {
		t.Fatalf("GroupOAuthClientRedirectOrigin must not unnest redirect_uris:\n%s", query)
	}
	if !strings.Contains(query, "c.redirect_origins @> ARRAY[sqlc.arg(origin)::text]") {
		t.Fatalf("GroupOAuthClientRedirectOrigin must probe redirect_origins GIN index:\n%s", query)
	}
}

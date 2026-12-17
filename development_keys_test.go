package authkit_test

import (
	"context"
	"strings"
	"testing"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/keys"
)

// TestNewRequiresPostgres enforces the hard-cut Engine invariant: Deps.Postgres
// is mandatory for authkit.New; DB-less JWT verification uses verify.Verifier.
func TestNewRequiresPostgres(t *testing.T) {
	_, err := authkit.New(context.Background(), authkit.Config{Issuer: "http://localhost:4780"}, authkit.Deps{KeySource: keys.Static{}})
	if err == nil || !strings.Contains(err.Error(), "Deps.Postgres is required") {
		t.Fatalf("authkit.New without Postgres = %v, want Deps.Postgres is required", err)
	}
}

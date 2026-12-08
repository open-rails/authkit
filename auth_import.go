package authkit

import (
	"context"
	"log/slog"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/logx"
)

// ImportsClient groups bulk migration imports and bootstrap manifest seeding.
// These are trusted host operations: your code decides, so they take no
// identity, and nothing on AuthKit's HTTP surface reaches them. The invariants
// still hold, and none of them lets an account someone else registered gain
// authority through an unverified email or phone, a username or an alias.
type ImportsClient struct {
	scope *clientScope
}

// Imports returns the bulk import and bootstrap manifest sub-client.
func (a *Client) Imports() *ImportsClient { return &ImportsClient{scope: &a.scope} }

// Imports returns the bulk import and bootstrap manifest sub-client scoped to
// this tenant.
func (t *TenantClient) Imports() *ImportsClient { return &ImportsClient{scope: &t.scope} }

// Users imports accounts in bulk (hundreds of thousands per call), in chunks
// that commit independently. Every row is reported: see iam.ImportRow and
// iam.ImportConflict. Invalid rows are rejected alone; a database error stops
// the import and the rows of committed chunks are still reported.
func (c *ImportsClient) Users(ctx context.Context, rows []iam.ImportUser, o iam.ImportOptions) (iam.ImportResult, error) {
	return c.scope.engine.ImportUsers(c.scope.operationContext(ctx), rows, o)
}

// SessionEvents imports up to 1000 historical sign-ins for existing accounts
// in the selected tenant. Entries commit independently; on a database error
// completed results are returned. A stable ID per account makes retries and
// concurrent calls safe. Entries older than the session-event retention (365
// days) are refused (negative retention keeps all history). It creates no
// sessions, sends nothing and changes no account state.
func (c *ImportsClient) SessionEvents(ctx context.Context, rows []iam.ImportSessionEvent) (iam.ImportSessionEventsResult, error) {
	return c.scope.engine.ImportSessionEvents(c.scope.operationContext(ctx), rows)
}

// SolanaLinks reserves legacy wallet addresses for their accounts without
// making them login methods; only a later Sign-In with Solana proof verifies
// one.
func (c *ImportsClient) SolanaLinks(ctx context.Context, rows []iam.ImportSolanaLink) (iam.ImportSolanaLinksResult, error) {
	return c.scope.engine.ImportSolanaLinks(c.scope.operationContext(ctx), rows)
}

// ApplyBootstrapManifest seeds accounts, their root roles and remote
// applications. See iam.BootstrapManifestUser for how existing accounts are
// found; nothing runs it implicitly.
func (c *ImportsClient) ApplyBootstrapManifest(ctx context.Context, m iam.BootstrapManifest, o iam.BootstrapOptions) (iam.BootstrapResult, error) {
	return c.scope.engine.ApplyBootstrapManifest(c.scope.operationContext(ctx), m, o)
}

// ParseBootstrapManifestYAML parses a bootstrap manifest without a Client or
// database, so a tool can check a file before connecting: it rejects empty
// manifests, structurally invalid entries and a root_role of another persona.
// An unknown key is logged on log (nil is slog.Default()) as a warning, with
// its path (users[0].nickname), and ignored. Imports().ApplyBootstrapManifest
// checks the rest against its Config: each root_role against Config.Roles,
// passwords against the policy, jwks_uri against the network policy.
func ParseBootstrapManifestYAML(raw []byte, log *slog.Logger) (iam.BootstrapManifest, error) {
	return engine.ParseBootstrapManifestYAML(raw, logx.Or(log))
}

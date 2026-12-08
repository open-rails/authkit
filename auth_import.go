package authkit

import (
	"context"
	"log/slog"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/logx"
)

// Bootstrap, the first admin, bulk import and provider links. These are host
// operations: your code decides, so they take no identity, and nothing on
// AuthKit's HTTP surface reaches them. The invariants still hold, and none of
// them lets an account someone else registered gain authority through an
// unverified email or phone, a username or an alias.

// ApplyBootstrapManifest seeds accounts, their root roles and remote
// applications. See iam.BootstrapManifestUser for how existing accounts are
// found; nothing runs it implicitly.
func (a *Client) ApplyBootstrapManifest(ctx context.Context, m iam.BootstrapManifest, o iam.BootstrapOptions, opts ...Option) (iam.BootstrapResult, error) {
	return a.engine.ApplyBootstrapManifest(a.operationContext(ctx), m, o, opts...)
}

// EnsureUserRole makes the account u names hold role in group, and is safe
// to call on every boot. With no account for the email or phone, it creates one
// without credentials and with the contact unverified: only a proof of that
// contact (a password reset or a passwordless sign-in) can ever sign in to it,
// and that proof verifies it. An existing account is used when u is its id,
// when the contact is verified, or when it already holds role, the group's
// owner role, or a role covering role (a re-run, including on the account an
// earlier call created). Any other account gets iam.ErrContactNotVerified,
// so a pre-registered account is never adopted. A username never finds one.
func (a *Client) EnsureUserRole(ctx context.Context, group iam.GroupRef, u iam.UserRef, role iam.Role, opts ...Option) (iam.User, error) {
	return a.engine.EnsureUserRole(a.operationContext(ctx), group, u, role, opts...)
}

// ImportUsers imports accounts in bulk (hundreds of thousands per call), in
// chunks that commit independently. Every row is reported: see iam.ImportRow
// and iam.ImportConflict. Invalid rows are rejected alone; a database error
// stops the import and the rows of committed chunks are still reported.
func (a *Client) ImportUsers(ctx context.Context, rows []iam.ImportUser, o iam.ImportOptions, opts ...Option) (iam.ImportResult, error) {
	return a.engine.ImportUsers(a.operationContext(ctx), rows, o, opts...)
}

// ImportSessionEvents imports up to 1000 historical sign-ins for existing
// accounts in the selected tenant. Entries commit independently; on a database
// error completed results are returned. A stable ID per account makes retries
// and concurrent calls safe. Entries older than the session-event retention (365 days) are
// refused (negative retention keeps all history). It creates no sessions, sends
// nothing and changes no account state. Like ImportUsers, options are unsupported.
func (a *Client) ImportSessionEvents(ctx context.Context, rows []iam.ImportSessionEvent, opts ...Option) (iam.ImportSessionEventsResult, error) {
	return a.engine.ImportSessionEvents(a.operationContext(ctx), rows, opts...)
}

// ImportSolanaLinks reserves legacy wallet addresses for their accounts
// without making them login methods; only a later Sign-In with Solana proof
// verifies one.
func (a *Client) ImportSolanaLinks(ctx context.Context, rows []iam.ImportSolanaLink, opts ...Option) (iam.ImportSolanaLinksResult, error) {
	return a.engine.ImportSolanaLinks(a.operationContext(ctx), rows, opts...)
}

// LinkProvider links an external identity to an account as a login method.
// Browser flows link through the provider login instead.
func (a *Client) LinkProvider(ctx context.Context, userID string, l iam.ProviderLink, opts ...Option) error {
	return a.engine.LinkProvider(a.operationContext(ctx), userID, l, opts...)
}

// ReconcileProvider sets a live account's identity for desired.Issuer as a
// trusted host operation. An empty desired.Subject removes it; an empty
// expectedSubject expects no link. If the desired subject already matches,
// it succeeds without changing metadata, even when the expectation is stale.
// Otherwise the current subject must match
// expectedSubject (iam.ErrProviderSubjectMismatch). Replacement is atomic;
// other issuers are untouched. Removal refuses iam.ErrCannotUnlinkLastLoginMethod
// when no other sign-in method would remain. An identity held by another
// account is iam.ErrProviderAlreadyLinked. Like LinkProvider, it takes no
// options and has no HTTP route.
func (a *Client) ReconcileProvider(ctx context.Context, userID, expectedSubject string, desired iam.ProviderLink, opts ...Option) error {
	return a.engine.ReconcileProvider(a.operationContext(ctx), userID, expectedSubject, desired, opts...)
}

// ParseBootstrapManifestYAML parses a bootstrap manifest without a Client or
// database, so a tool can check a file before connecting: it rejects empty
// manifests, structurally invalid entries and a root_role of another persona.
// An unknown key is logged on log (nil is slog.Default()) as a warning, with
// its path (users[0].nickname), and ignored. Client.ApplyBootstrapManifest
// checks the rest against its Config: each root_role against Config.Roles,
// passwords against the policy, jwks_uri against the network policy.
func ParseBootstrapManifestYAML(raw []byte, log *slog.Logger) (iam.BootstrapManifest, error) {
	return engine.ParseBootstrapManifestYAML(raw, logx.Or(log))
}

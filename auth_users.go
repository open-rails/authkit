package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/ops"
)

// UsersClient groups account directory, lifecycle, username and external
// provider operations.
//
// Reads take no identity: the host is the trust boundary. Host operations
// (Create, Purge, ResetMFA, LinkProvider, ReconcileProvider) take none either:
// your code decides. Every other mutation takes the identity right after ctx;
// iam.SystemIdentity() is trusted host authority, and any other identity needs
// rule ACCT: the named root:users:* permission, outranking the target account
// on root (a peer or superior is iam.ErrAccountAuthorityEscalation: demote it
// first) and covering its grants in every group it holds a role in.
type UsersClient struct {
	scope *clientScope
}

// Users returns the account operations sub-client.
func (a *Client) Users() *UsersClient { return &UsersClient{scope: &a.scope} }

// Users returns the account operations sub-client scoped to this tenant.
func (t *TenantClient) Users() *UsersClient { return &UsersClient{scope: &t.scope} }

// Get returns one live account by iam.UserByID, UserByEmail, UserByPhone or
// UserByUsername. Soft-deleted accounts are excluded; use GetIncludingDeleted
// to include them. A miss is iam.ErrUserNotFound. An address match proves
// nothing about who owns the account unless EmailVerified or PhoneVerified is
// set: never grant authority to an account found by an unverified address.
func (c *UsersClient) Get(ctx context.Context, ref iam.UserRef) (iam.User, error) {
	return c.scope.engine.User(c.scope.operationContext(ctx), ref)
}

// GetIncludingDeleted returns one account by ref, soft-deleted accounts
// included. A miss is iam.ErrUserNotFound.
func (c *UsersClient) GetIncludingDeleted(ctx context.Context, ref iam.UserRef) (iam.User, error) {
	return c.scope.engine.User(c.scope.operationContext(ctx), ref, ops.IncludeDeleted())
}

// GetMany returns the accounts among any number of ids, deleted ones included;
// unknown ids are absent. It carries contact details: render other people with
// Public.
func (c *UsersClient) GetMany(ctx context.Context, ids []string) (map[string]iam.User, error) {
	return c.scope.engine.Users(c.scope.operationContext(ctx), ids)
}

// Public returns what other people may see of any number of ids: deleted
// accounts are tombstones, unknown ids are absent.
func (c *UsersClient) Public(ctx context.Context, ids []string) (map[string]iam.PublicUser, error) {
	return c.scope.engine.PublicUsers(c.scope.operationContext(ctx), ids)
}

// List pages through the user directory. Each entry carries the account's root
// role and, with q.WithEntitlements, its entitlements; q.Total counts every
// match.
func (c *UsersClient) List(ctx context.Context, q iam.UserQuery) (iam.ListPage[iam.UserEntry], error) {
	return c.scope.engine.ListUsers(c.scope.operationContext(ctx), q)
}

// Metrics reports the tenant's accounts by UTC day: registrations, imports,
// and the accounts active and signed in, with the weekly and monthly active
// accounts and stickiness as of the last day. An account is active on a day it
// makes an authenticated request, signs in or refreshes a session; AuthKit
// records that once per account per day, at the first.
func (c *UsersClient) Metrics(ctx context.Context, q iam.UserMetricsQuery) (iam.UserMetrics, error) {
	return c.scope.engine.UserMetrics(c.scope.operationContext(ctx), q)
}

// Create creates a native account. Host operation: your code decides.
func (c *UsersClient) Create(ctx context.Context, u iam.NewUser) (iam.User, error) {
	return c.scope.engine.CreateUser(c.scope.operationContext(ctx), u)
}

// Update changes an account under ACCT(root:users:manage). An account may
// change its own Username and PreferredLanguage. MFARequired and
// PasswordResetRequired are administrators' persistent requirements; role and
// deployment requirements remain effective when false. Setting
// PasswordResetRequired revokes the account's active password sessions while
// leaving OAuth, passkey, and Solana sessions intact. Password, PasswordHash,
// RemovePassword and the verified flags are system-only. A verified flag
// asserts a proof, so never set one on another system's word: on an account
// with no proven contact it first retires the pre-proof credentials and the
// addresses the flags don't cover. An email change never moves the account's
// email factor.
func (c *UsersClient) Update(ctx context.Context, who auth.Identity, userID string, u iam.UserUpdate) (iam.User, error) {
	return c.scope.engine.UpdateUser(c.scope.operationContext(ctx), who, userID, u)
}

// RequirePasswordResetForAll marks every live passworded account in this tenant
// with password_reset_required and revokes their active password-established
// sessions (leaving OAuth, passkey, and Solana wallet sessions intact).
// System-only: requires iam.SystemIdentity(). Returns the number of newly
// flagged accounts.
func (c *UsersClient) RequirePasswordResetForAll(ctx context.Context, who auth.Identity) (int64, error) {
	return c.scope.engine.RequirePasswordResetForAll(c.scope.operationContext(ctx), who)
}

// PatchPublicMetadata applies patch to the account's public metadata
// (iam.PublicUser.PublicMetadata) as an RFC 7396 JSON Merge Patch under
// ACCT(root:users:manage), never on the identity's own account: objects merge
// recursively, a nil value deletes its key, and any other value (arrays
// included) replaces the one it names. Only the host writes public metadata,
// and anyone may read it: GET /me, GET /users and Public return it whole. Keep
// private data in your own tables, keyed by the account id.
func (c *UsersClient) PatchPublicMetadata(ctx context.Context, who auth.Identity, userID string, patch map[string]any) error {
	return c.scope.engine.PatchPublicMetadata(c.scope.operationContext(ctx), who, userID, patch)
}

// Ban bans an account under ACCT(root:users:ban) and revokes its sessions,
// device keys, and the API keys and invitations it issued. Nobody bans
// themselves.
func (c *UsersClient) Ban(ctx context.Context, who auth.Identity, userID string, b iam.Ban) error {
	return c.scope.engine.Ban(c.scope.operationContext(ctx), who, userID, b)
}

// Unban lifts a ban under ACCT(root:users:ban). Nobody lifts their own ban.
func (c *UsersClient) Unban(ctx context.Context, who auth.Identity, userID string) error {
	return c.scope.engine.Unban(c.scope.operationContext(ctx), who, userID)
}

// Delete soft-deletes accounts under ACCT(root:users:delete), starting the
// 30-day recovery window; an account may delete itself. Only a self-deletion is
// undone by signing in; any other comes back through Restore. Results are per
// item; the error is a whole-call failure.
func (c *UsersClient) Delete(ctx context.Context, who auth.Identity, ids []string) ([]iam.OpResult, error) {
	return c.scope.engine.DeleteUsers(c.scope.operationContext(ctx), who, ids)
}

// Restore restores soft-deleted accounts within their recovery window under
// ACCT(root:users:delete).
func (c *UsersClient) Restore(ctx context.Context, who auth.Identity, ids []string) ([]iam.OpResult, error) {
	return c.scope.engine.RestoreUsers(c.scope.operationContext(ctx), who, ids)
}

// Purge ends the recovery window of accounts now; the rows go once the host
// deletion callbacks complete, and each username stays reserved as the naming
// policy says (forever). Host operation: your code decides.
//
// <schema>.users(id) is the one AuthKit column a host table may reference: a
// foreign key ON DELETE CASCADE (or SET NULL) keeps host rows for as long as
// the account row exists, through the recovery window, and removes them with
// it at purge. Every other AuthKit table is private.
func (c *UsersClient) Purge(ctx context.Context, ids []string) ([]iam.OpResult, error) {
	return c.scope.engine.PurgeUsers(c.scope.operationContext(ctx), ids)
}

// ResetMFA recovers an account that lost its second factors, such as a
// passkey-only account answering passkey_required. It deletes the account's
// passkeys, 2FA factors and backup codes, revokes its device keys and
// sessions, and notifies its address through the email sender. Roles stay:
// when one needs MFA, or 2FA is Required, the next sign-in enrolls a factor.
// Host operation: your code decides, so verify who is asking before calling
// it.
func (c *UsersClient) ResetMFA(ctx context.Context, userID string) error {
	return c.scope.engine.ResetAccountMFA(c.scope.operationContext(ctx), userID)
}

// CheckUsername reports whether a new account could take name: nil, the
// username policy's validation error, iam.ErrUsernameInUse, or the
// NameAdmission refusal. A name is in use while any account holds it, as its
// name or a live alias, including its own; the answer says nothing more about
// that account. Serve it to untrusted callers only rate-limited.
func (c *UsersClient) CheckUsername(ctx context.Context, name string) error {
	return c.scope.engine.CheckUsername(c.scope.operationContext(ctx), name)
}

// GenerateUsername returns a currently available name from Config.Usernames
// plus exactly three random decimal digits. It does not reserve the name.
func (c *UsersClient) GenerateUsername(ctx context.Context) (string, error) {
	return c.scope.engine.GenerateUsername(c.scope.operationContext(ctx))
}

// ResolveUsername resolves a username, current or a live alias of a renamed
// account, to its account. An expired alias, a deleted account and a name kept
// for a purged account are iam.ErrUserNotFound.
func (c *UsersClient) ResolveUsername(ctx context.Context, name string) (iam.NameResolution, error) {
	return c.scope.engine.ResolveUsername(c.scope.operationContext(ctx), name)
}

// NameReservations lists the names AuthKit holds for no one who may claim
// them (iam.NameReservation), by key: former names, deleted, purged and
// pending sign-ups' names, never an account's current name.
func (c *UsersClient) NameReservations(ctx context.Context, q iam.NameReservationQuery) (iam.ListPage[iam.NameReservation], error) {
	return c.scope.engine.NameReservations(c.scope.operationContext(ctx), q)
}

// ReleaseNames frees reserved names so anyone may claim them at once, under
// root:users:delete (a former name's owner must be outranked, as for
// ACCT). Each released name is recorded with who released it and why
// (iam.EventUsernameReleased). An account's own name is never released.
func (c *UsersClient) ReleaseNames(ctx context.Context, who auth.Identity, r iam.NameRelease) (iam.NameReleaseResult, error) {
	return c.scope.engine.ReleaseNames(c.scope.operationContext(ctx), who, r)
}

// LinkProvider links an external identity to an account as a login method.
// Browser flows link through the provider login instead.
func (c *UsersClient) LinkProvider(ctx context.Context, userID string, link iam.ProviderLink) error {
	return c.scope.engine.LinkProvider(c.scope.operationContext(ctx), userID, link)
}

// ReconcileProvider sets a live account's identity for desired.Issuer as a
// trusted host operation. An empty desired.Subject removes it; an empty
// expectedSubject expects no link. If the desired subject already matches, it
// succeeds without changing metadata, even when the expectation is stale.
// Otherwise the current subject must match expectedSubject
// (iam.ErrProviderSubjectMismatch). Replacement is atomic; other issuers are
// untouched. Removal refuses iam.ErrCannotUnlinkLastLoginMethod when no other
// sign-in method would remain. An identity held by another account is
// iam.ErrProviderAlreadyLinked.
func (c *UsersClient) ReconcileProvider(ctx context.Context, userID, expectedSubject string, desired iam.ProviderLink) error {
	return c.scope.engine.ReconcileProvider(c.scope.operationContext(ctx), userID, expectedSubject, desired)
}

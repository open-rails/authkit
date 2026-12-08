package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

// SessionsClient manages user sessions, session events, access token minting
// and device keys.
type SessionsClient struct {
	scope *clientScope
}

// Sessions returns the sessions, access tokens and device keys sub-client.
func (a *Client) Sessions() *SessionsClient { return &SessionsClient{scope: &a.scope} }

// Sessions returns the sessions sub-client scoped to this tenant.
func (t *TenantClient) Sessions() *SessionsClient { return &SessionsClient{scope: &t.scope} }

// List lists the account's live refresh sessions on this issuer.
func (c *SessionsClient) List(ctx context.Context, userID string) ([]iam.Session, error) {
	return c.scope.engine.Sessions(c.scope.operationContext(ctx), userID)
}

// Events pages the account's sign-in and session history, newest first:
// sign-ins, failed sign-ins, revocations and password changes.
func (c *SessionsClient) Events(ctx context.Context, userID string, q iam.SessionEventQuery) (iam.ListPage[iam.SessionEvent], error) {
	return c.scope.engine.ListSessionEvents(c.scope.operationContext(ctx), userID, q)
}

// Revoke revokes one refresh session under ACCT(root:users:manage), where
// covering a peer suffices; an account may revoke its own.
func (c *SessionsClient) Revoke(ctx context.Context, who auth.Identity, userID, sessionID string) error {
	return c.scope.engine.RevokeSession(c.scope.operationContext(ctx), who, userID, sessionID)
}

// RevokeAll revokes the account's refresh sessions on every account issuer and
// its device keys, under ACCT(root:users:manage), where covering a peer
// suffices, so staff can contain a compromised peer; an account may revoke its
// own. It records iam.EventUserSessionsRevoked. Their access tokens are
// refused at once by every session check (permission checks, verify.Sensitive,
// account changes) and pass stateless verification until they expire.
func (c *SessionsClient) RevokeAll(ctx context.Context, who auth.Identity, userID string) (iam.AccountSessionRevocation, error) {
	return c.scope.engine.RevokeAccountSessions(c.scope.operationContext(ctx), who, userID)
}

// MintAccessToken mints an access token for a live account outside any login
// flow. A claim in o.Claims named like one of AuthKit's own
// (docs/stability.md) is refused with invalid_request. Host operation: your
// code decides.
func (c *SessionsClient) MintAccessToken(ctx context.Context, userID string, o iam.AccessTokenOptions) (iam.Token, error) {
	return c.scope.engine.MintAccessToken(c.scope.operationContext(ctx), userID, o)
}

// DeviceKeys returns the account's device keys in enrollment order, revoked
// ones included. iam.ErrDeviceKeysDisabled unless HTTP.Groups mounts
// iam.RouteDeviceKeys.
func (c *SessionsClient) DeviceKeys(ctx context.Context, userID string) ([]iam.DeviceKey, error) {
	return c.scope.engine.DeviceKeys(c.scope.operationContext(ctx), userID)
}

// CheckSession is the gate verify.RequireSession applies, for callers holding
// verified claims: nil when the session or device key cl was minted from is
// still active, else iam.ErrSessionRevoked. A user's token names one, and so
// does this issuer's jwt-bearer token: the device key that signed its
// capability. A token minted without one is refused. Any other credential is
// forbidden.
func (a *Client) CheckSession(ctx context.Context, cl verify.Claims) error {
	return a.scope.engine.CheckSession(a.scope.operationContext(ctx), cl)
}

// CheckSession is Client.CheckSession for this TenantClient.
func (t *TenantClient) CheckSession(ctx context.Context, cl verify.Claims) error {
	return t.scope.engine.CheckSession(t.scope.operationContext(ctx), cl)
}

// CheckRecentSignIn is the gate verify.Sensitive applies: CheckSession, and
// the user's own token, signed in within the last 15 minutes, with the second
// factor when the account has one; otherwise step_up_required (its metadata
// lists the account's step-up methods).
func (a *Client) CheckRecentSignIn(ctx context.Context, cl verify.Claims) error {
	return a.scope.engine.CheckRecentSignIn(a.scope.operationContext(ctx), cl)
}

// CheckRecentSignIn is Client.CheckRecentSignIn for this TenantClient.
func (t *TenantClient) CheckRecentSignIn(ctx context.Context, cl verify.Claims) error {
	return t.scope.engine.CheckRecentSignIn(t.scope.operationContext(ctx), cl)
}

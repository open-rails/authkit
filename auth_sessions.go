package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

// Sessions and access tokens.

// Sessions lists the account's live refresh sessions on this issuer.
func (a *Client) Sessions(ctx context.Context, userID string) ([]iam.Session, error) {
	return a.engine.Sessions(a.operationContext(ctx), userID)
}

// ListSessionEvents pages the account's sign-in and session history, newest
// first: sign-ins, failed sign-ins, revocations and password changes.
func (a *Client) ListSessionEvents(ctx context.Context, userID string, q iam.SessionEventQuery) (iam.ListPage[iam.SessionEvent], error) {
	return a.engine.ListSessionEvents(a.operationContext(ctx), userID, q)
}

// RevokeSession revokes one refresh session under ACCT(root:users:manage),
// where covering a peer suffices; an account may revoke its own.
func (a *Client) RevokeSession(ctx context.Context, who auth.Identity, userID, sessionID string, opts ...Option) error {
	return a.engine.RevokeSession(a.operationContext(ctx), who, userID, sessionID, opts...)
}

// RevokeAccountSessions revokes the account's refresh sessions on every
// account issuer and its device keys, under
// ACCT(root:users:manage), where covering a peer suffices, so staff can
// contain a compromised peer; an account may revoke its own. It records iam.EventUserSessionsRevoked. Their
// access tokens are refused at once by every session check (permission
// checks, verify.Sensitive, account changes) and pass stateless verification
// until they expire.
func (a *Client) RevokeAccountSessions(ctx context.Context, who auth.Identity, userID string, opts ...Option) (iam.AccountSessionRevocation, error) {
	return a.engine.RevokeAccountSessions(a.operationContext(ctx), who, userID, opts...)
}

// MintAccessToken mints an access token for a live account outside any login
// flow. A claim in o.Claims named like one of AuthKit's own
// (docs/stability.md) is refused with invalid_request. Host operation: your
// code decides.
func (a *Client) MintAccessToken(ctx context.Context, userID string, o iam.AccessTokenOptions, opts ...Option) (iam.Token, error) {
	return a.engine.MintAccessToken(a.operationContext(ctx), userID, o, opts...)
}

// CheckSession is the gate verify.RequireSession applies, for callers holding
// verified claims: nil when the session or device key cl was minted from is
// still active, else iam.ErrSessionRevoked. A user's token names one, and so
// does this issuer's jwt-bearer token: the device key that signed its
// capability. A token minted without one is refused. Any other credential
// is forbidden.
func (a *Client) CheckSession(ctx context.Context, cl verify.Claims) error {
	return a.engine.CheckSession(a.operationContext(ctx), cl)
}

// CheckRecentSignIn is the gate verify.Sensitive applies: CheckSession, and
// the user's own token, signed in within the last 15 minutes, with the second
// factor when the account has one; otherwise step_up_required (its metadata
// lists the account's step-up methods).
func (a *Client) CheckRecentSignIn(ctx context.Context, cl verify.Claims) error {
	return a.engine.CheckRecentSignIn(a.operationContext(ctx), cl)
}

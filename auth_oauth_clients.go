package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// OAuthClient manages group OAuth clients and user OAuth consents.
//
// A group of a persona declared with OAuthClients registers OAuth clients
// (RFC 7591 metadata) that sign its users in here, such as a merchant's "Sign
// in with openrails.app". They are third-party: each user consents to the
// scopes one asks for, it gets only proven contact claims, and its tokens act
// only in its group. Changes take CAP <persona>:credentials:manage in the
// group (rule ACCT does not apply).
type OAuthClient struct {
	scope *clientScope
}

// OAuth returns the group OAuth clients and consents sub-client.
func (a *Client) OAuth() *OAuthClient { return &OAuthClient{scope: &a.scope} }

// OAuth returns the group OAuth clients and consents sub-client scoped to this
// tenant.
func (t *TenantClient) OAuth() *OAuthClient { return &OAuthClient{scope: &t.scope} }

// CreateClient registers an OAuth client in the group. A client_secret_basic
// client's secret is in the answer this once. A group holds at most
// iam.MaxGroupOAuthClients.
func (c *OAuthClient) CreateClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewOAuthClient) (iam.OAuthClientCreated, error) {
	return c.scope.engine.CreateGroupOAuthClient(c.scope.groupContext(ctx), who, ref, n)
}

// ListClients returns the group's OAuth clients, oldest first.
func (c *OAuthClient) ListClients(ctx context.Context, ref iam.GroupRef) ([]iam.OAuthClient, error) {
	return c.scope.engine.GroupOAuthClients(c.scope.groupContext(ctx), ref)
}

// GetClient returns one of the group's OAuth clients, else
// iam.ErrOAuthClientNotFound.
func (c *OAuthClient) GetClient(ctx context.Context, ref iam.GroupRef, clientID string) (iam.OAuthClient, error) {
	return c.scope.engine.GroupOAuthClient(c.scope.groupContext(ctx), ref, clientID)
}

// UpdateClient changes one of the group's OAuth clients. Disabled refuses its
// sign-ins, and every token it holds at its next use.
func (c *OAuthClient) UpdateClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string, u iam.OAuthClientUpdate) (iam.OAuthClient, error) {
	return c.scope.engine.UpdateGroupOAuthClient(c.scope.groupContext(ctx), who, ref, clientID, u)
}

// RotateClientSecret replaces a client_secret_basic client's secret and
// returns the new one this once; the old one stops at once.
func (c *OAuthClient) RotateClientSecret(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string) (string, error) {
	return c.scope.engine.RotateGroupOAuthClientSecret(c.scope.groupContext(ctx), who, ref, clientID)
}

// DeleteClient deletes one of the group's OAuth clients and every consent to
// it; its tokens are refused at their next use. Deleting the group deletes its
// clients.
func (c *OAuthClient) DeleteClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string) error {
	return c.scope.engine.DeleteGroupOAuthClient(c.scope.groupContext(ctx), who, ref, clientID)
}

// Consents returns the group clients the user consented to (their "connected
// apps"), newest change first.
func (c *OAuthClient) Consents(ctx context.Context, userID string) ([]iam.OAuthConsent, error) {
	return c.scope.engine.OAuthConsents(c.scope.operationContext(ctx), userID)
}

// RevokeConsent withdraws the user's consent to a group client, as the host
// (unlinking a merchant): the client's refresh tokens for the user end at
// their next use, its back-channel logout is sent when it registered one, and
// oauth_consent.revoked is recorded. iam.ErrOAuthConsentNotFound when there is
// none.
func (c *OAuthClient) RevokeConsent(ctx context.Context, userID, clientID string) error {
	return c.scope.engine.RevokeConsent(c.scope.operationContext(ctx), userID, clientID)
}

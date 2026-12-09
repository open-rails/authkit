package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// PersonalTokensClient manages optional, self-managed personal access tokens.
// Creation and revocation require the user's current interactive sign-in and
// recent proof.
type PersonalTokensClient struct {
	scope *clientScope
}

// PersonalTokens returns the personal access tokens sub-client.
func (a *Client) PersonalTokens() *PersonalTokensClient {
	return &PersonalTokensClient{scope: &a.scope}
}

// PersonalTokens returns the personal access tokens sub-client scoped to this
// tenant.
func (t *TenantClient) PersonalTokens() *PersonalTokensClient {
	return &PersonalTokensClient{scope: &t.scope}
}

// Create issues a personal access token for who.
func (c *PersonalTokensClient) Create(ctx context.Context, who auth.Identity, in iam.NewPersonalAccessToken) (iam.PersonalAccessTokenCreated, error) {
	return c.scope.engine.CreatePersonalAccessToken(c.scope.operationContext(ctx), who, in)
}

// List lists who's personal access tokens.
func (c *PersonalTokensClient) List(ctx context.Context, who auth.Identity, page iam.PageRequest) (iam.ListPage[iam.PersonalAccessToken], error) {
	return c.scope.engine.ListPersonalAccessTokens(c.scope.operationContext(ctx), who, page)
}

// Revoke revokes one of who's personal access tokens.
func (c *PersonalTokensClient) Revoke(ctx context.Context, who auth.Identity, id string) error {
	return c.scope.engine.RevokePersonalAccessToken(c.scope.operationContext(ctx), who, id)
}

// Resolve authenticates a presented personal access token.
func (c *PersonalTokensClient) Resolve(ctx context.Context, token string) (iam.ResolvedPersonalAccessToken, error) {
	return c.scope.engine.ResolvePersonalAccessToken(c.scope.operationContext(ctx), token)
}

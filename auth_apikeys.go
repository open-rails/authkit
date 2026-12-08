package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// APIKeysClient manages long-lived machine credentials owned by a permission
// group. A key holds one role of its group. Its creator is audit metadata, not
// its owner.
type APIKeysClient struct {
	scope *clientScope
}

// APIKeys returns the group API key operations sub-client.
func (a *Client) APIKeys() *APIKeysClient { return &APIKeysClient{scope: &a.scope} }

// APIKeys returns the group API key operations sub-client scoped to this tenant.
func (t *TenantClient) APIKeys() *APIKeysClient { return &APIKeysClient{scope: &t.scope} }

// Create issues a key holding k.Role in ref. The identity needs
// <persona>:credentials:manage and must cover the role; only a user or the
// system issues credentials (the system's keys have no creator). The secret is
// returned once.
func (c *APIKeysClient) Create(ctx context.Context, who auth.Identity, ref iam.GroupRef, k iam.NewAPIKey) (iam.APIKeyCreated, error) {
	return c.scope.engine.CreateAPIKey(c.scope.groupContext(ctx), who, ref, k)
}

// List lists the group's keys, newest first, including revoked and expired
// ones.
func (c *APIKeysClient) List(ctx context.Context, ref iam.GroupRef, page iam.PageRequest) (iam.ListPage[iam.APIKey], error) {
	return c.scope.engine.ListAPIKeys(c.scope.groupContext(ctx), ref, page)
}

// Revoke revokes the group's key id; it needs the authority to issue the key's
// role. Revoking a revoked key is a no-op; an id unknown in the group is
// iam.ErrAPIKeyNotFound.
func (c *APIKeysClient) Revoke(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	return c.scope.engine.RevokeAPIKey(c.scope.groupContext(ctx), who, ref, id)
}

// Resolve authenticates a presented token: iam.ErrAPIKeyInvalid,
// iam.ErrAPIKeyRevoked or iam.ErrAPIKeyExpired. The verifier resolves API keys
// through it.
func (c *APIKeysClient) Resolve(ctx context.Context, token string) (iam.ResolvedAPIKey, error) {
	return c.scope.engine.ResolveAPIKey(c.scope.operationContext(ctx), token)
}

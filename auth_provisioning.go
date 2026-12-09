package authkit

import (
	"context"

	"github.com/open-rails/authkit/iam"
)

// ProvisioningClient manages outbound SCIM provisioning targets and selected
// user provisioning.
type ProvisioningClient struct {
	scope *clientScope
}

// Provisioning returns the outbound provisioning sub-client.
func (a *Client) Provisioning() *ProvisioningClient { return &ProvisioningClient{scope: &a.scope} }

// Provisioning returns the outbound provisioning sub-client scoped to this
// tenant.
func (t *TenantClient) Provisioning() *ProvisioningClient {
	return &ProvisioningClient{scope: &t.scope}
}

// ProvisionUsers selects accounts for a Selected provisioning target, which
// receives only those: each is sent to it and kept current there, until
// DeprovisionUsers or its purge. Select the people the target needs, such as a
// customer when their billing relationship with the service begins. An account
// of another tenant, unknown, malformed or selected already is skipped; a
// target that is not configured, or not Selected, is an error.
func (c *ProvisioningClient) ProvisionUsers(ctx context.Context, target string, userIDs []string) error {
	return c.scope.engine.ProvisionUsers(c.scope.operationContext(ctx), target, userIDs)
}

// DeprovisionUsers ends accounts' selection for a Selected provisioning
// target: each one it holds is deleted there.
func (c *ProvisioningClient) DeprovisionUsers(ctx context.Context, target string, userIDs []string) error {
	return c.scope.engine.DeprovisionUsers(c.scope.operationContext(ctx), target, userIDs)
}

// Targets reports the delivery of each Config.Provisioning target: when it
// last delivered everything it sent, since when it has been failing and why,
// and how many users wait to be sent.
func (c *ProvisioningClient) Targets(ctx context.Context) ([]iam.ProvisioningTarget, error) {
	return c.scope.engine.ProvisioningTargets(c.scope.operationContext(ctx))
}

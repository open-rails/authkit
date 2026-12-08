package authkit

import (
	"context"

	"github.com/open-rails/authkit/iam"
)

// ProvisioningTargets reports the delivery of each Config.Provisioning
// target: when it last delivered everything it sent, since when it has been
// failing and why, and how many users wait to be sent.
func (a *Client) ProvisioningTargets(ctx context.Context) ([]iam.ProvisioningTarget, error) {
	return a.engine.ProvisioningTargets(a.operationContext(ctx))
}

// ProvisionUsers selects accounts for a Selected provisioning target, which
// receives only those: each is sent to it and kept current there, until
// DeprovisionUsers or its purge. Select the people the target needs, such as
// a customer when their billing relationship with the service begins. An
// account of another tenant, unknown, malformed or selected already is
// skipped; a target that is not configured, or not Selected, is an error.
func (a *Client) ProvisionUsers(ctx context.Context, target string, userIDs []string) error {
	return a.engine.ProvisionUsers(a.operationContext(ctx), target, userIDs)
}

// DeprovisionUsers ends accounts' selection for a Selected provisioning
// target: each one it holds is deleted there.
func (a *Client) DeprovisionUsers(ctx context.Context, target string, userIDs []string) error {
	return a.engine.DeprovisionUsers(a.operationContext(ctx), target, userIDs)
}

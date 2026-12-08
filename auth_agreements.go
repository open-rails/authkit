package authkit

import (
	"context"

	"github.com/open-rails/authkit/iam"
)

// AgreementsClient manages user agreement versions and acceptances.
type AgreementsClient struct {
	scope *clientScope
}

// Agreements returns the agreements sub-client.
func (a *Client) Agreements() *AgreementsClient { return &AgreementsClient{scope: &a.scope} }

// Agreements returns the agreements sub-client scoped to this tenant.
func (t *TenantClient) Agreements() *AgreementsClient { return &AgreementsClient{scope: &t.scope} }

// Due returns the sign-up agreements the user is asked to accept now: one the
// account never accepted, or accepted at an earlier version.
func (c *AgreementsClient) Due(ctx context.Context, userID string) ([]iam.Agreement, error) {
	return c.scope.engine.AgreementsDue(c.scope.operationContext(ctx), userID)
}

// UserAcceptances returns every version of a Config.Agreements document the
// user accepted, with when and where (registration, their account, or the
// host). Gate a feature on a document's current version: OpenRails' network
// API on its network terms, say.
func (c *AgreementsClient) UserAcceptances(ctx context.Context, userID string) ([]iam.AgreementAcceptance, error) {
	return c.scope.engine.UserAgreements(c.scope.operationContext(ctx), userID)
}

// Accept records the user's acceptance of documents at their current versions,
// given in the host's own flow (a merchant sign-up's terms, say); an earlier
// version is iam.ErrAgreementRequired.
func (c *AgreementsClient) Accept(ctx context.Context, userID string, agreements []iam.AgreementRef) error {
	return c.scope.engine.AcceptAgreements(c.scope.operationContext(ctx), userID, agreements)
}

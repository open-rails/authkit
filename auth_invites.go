package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// InvitationsClient manages group invitations: single-use links, emailed
// invitations that admit registration, and federated remote invitations. Each
// dies with its creator's authority.
type InvitationsClient struct {
	scope *clientScope
}

// Invitations returns the invitation operations sub-client.
func (a *Client) Invitations() *InvitationsClient { return &InvitationsClient{scope: &a.scope} }

// Invitations returns the invitation operations sub-client scoped to this tenant.
func (t *TenantClient) Invitations() *InvitationsClient { return &InvitationsClient{scope: &t.scope} }

// Create creates an invite link (n.Email empty) that grants n.Role to the
// account using it, or emails an invitation to n.Email when email is available
// (InvitationCreated.Emailed, with no code: it went to the address alone); else
// the inviter shares its URL. Either code admits a registration. A link, and
// an email invitation carrying a role, need the group's
// <persona>:members:manage and coverage of the role; a plain email invitation
// (no role) is created in the root or owning tenant group and needs its
// users:invite permission. Only a user or the system issues credentials. A
// code is returned once.
func (c *InvitationsClient) Create(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewInvitation) (iam.InvitationCreated, error) {
	return c.scope.engine.CreateInvitation(c.scope.groupContext(ctx), who, ref, n)
}

// List lists the group's invitations, newest first, active or not (never their
// codes). Root's include the plain email invitations.
func (c *InvitationsClient) List(ctx context.Context, ref iam.GroupRef, page iam.PageRequest) (iam.ListPage[iam.Invitation], error) {
	return c.scope.engine.ListInvitations(c.scope.groupContext(ctx), ref, page)
}

// Revoke revokes the group's invitation id; it needs the authority to issue
// it. Revoking a revoked or redeemed invitation is a no-op; an id unknown in
// the group is iam.ErrInvitationNotFound.
func (c *InvitationsClient) Revoke(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	return c.scope.engine.RevokeInvitation(c.scope.groupContext(ctx), who, ref, id)
}

// ListRemote returns the invitations v, a trusted issuer's user token with a
// verified email, may accept in its group; none for any other credential.
func (c *InvitationsClient) ListRemote(ctx context.Context, v auth.Verified) ([]iam.Invitation, error) {
	return c.scope.engine.RemoteInvitations(c.scope.operationContext(ctx), v)
}

// AcceptRemote redeems one of v's remote invitations and returns the role v's
// user now holds in the group; iam.ErrInvitationNotFound for any other id.
func (c *InvitationsClient) AcceptRemote(ctx context.Context, v auth.Verified, id string) (iam.Role, error) {
	return c.scope.engine.AcceptRemoteInvitation(c.scope.operationContext(ctx), v, id)
}

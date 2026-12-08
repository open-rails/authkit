package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// RemoteAppsClient manages external issuers (remote applications) controlled
// by a permission group and the roles trusted issuers' users hold in a group.
//
// A remote application is an external issuer controlled by one group,
// addressed by its id (iam.AppByID) or its issuer (iam.AppByIssuer): the
// registry a resource server reads to trust that issuer's access tokens, its
// role in the group their ceiling. AuthKit itself accepts no token it signs.
// Every mutation takes an auth.Identity: registering one needs
// <persona>:credentials:manage in the group; changing or deleting an existing
// one also needs coverage of every role it holds, because whoever controls its
// keys acts as it. Only the system registers applications a group cannot
// change (trust root manual).
type RemoteAppsClient struct {
	scope *clientScope
}

// RemoteApps returns the remote applications sub-client.
func (a *Client) RemoteApps() *RemoteAppsClient { return &RemoteAppsClient{scope: &a.scope} }

// RemoteApps returns the remote applications sub-client scoped to this tenant.
func (t *TenantClient) RemoteApps() *RemoteAppsClient { return &RemoteAppsClient{scope: &t.scope} }

// Declare makes apps the group ref's declared remote applications, as
// Config.RemoteApplications does for root: the system registers each (Issuer,
// JWKSURI or PublicKeys, Enabled) in ref with Role as its role there, none
// when zero, and disables the ones this deployment declared in ref before and
// no longer lists. A host whose groups are made after New (a merchant's)
// declares them once the group exists.
func (c *RemoteAppsClient) Declare(ctx context.Context, ref iam.GroupRef, apps []iam.RemoteApplication) error {
	return c.scope.engine.DeclareRemoteApplications(c.scope.groupContext(ctx), ref, apps)
}

// Upsert registers the issuer app.Issuer in the group ref, or updates it
// there. TrustRoot is the system's to set; other identities register at trust
// root user.
func (c *RemoteAppsClient) Upsert(ctx context.Context, who auth.Identity, ref iam.GroupRef, app iam.RemoteApplication) (iam.RemoteApplication, error) {
	return c.scope.engine.UpsertRemoteApplication(c.scope.groupContext(ctx), who, ref, app)
}

// Delete deletes the application id that ref controls; an id unknown in ref is
// iam.ErrRemoteApplicationNotFound. Only the system deletes a
// system-registered application.
func (c *RemoteAppsClient) Delete(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	return c.scope.engine.DeleteRemoteApplication(c.scope.groupContext(ctx), who, ref, id)
}

// Get returns one application, disabled ones included (Enabled), with its role
// in its group and the permissions that role confers now; else
// iam.ErrRemoteApplicationNotFound.
func (c *RemoteAppsClient) Get(ctx context.Context, ref iam.AppRef) (iam.RemoteApplication, error) {
	return c.scope.engine.RemoteApplication(c.scope.groupContext(ctx), ref)
}

// List lists the applications ref controls, newest first.
func (c *RemoteAppsClient) List(ctx context.Context, ref iam.GroupRef, page iam.PageRequest) (iam.ListPage[iam.RemoteApplication], error) {
	return c.scope.engine.ListRemoteApplications(c.scope.groupContext(ctx), ref, page)
}

// UserRoles returns the roles trusted issuers' users hold in the group ref.
func (c *RemoteAppsClient) UserRoles(ctx context.Context, ref iam.GroupRef) ([]iam.RemoteUserRole, error) {
	return c.scope.engine.RemoteUserRoles(c.scope.groupContext(ctx), ref)
}

// RemoveUserRole ends the role a trusted issuer's user holds in the group ref,
// as who: <persona>:members:manage and coverage of the role.
func (c *RemoteAppsClient) RemoveUserRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, remoteUserID string) error {
	return c.scope.engine.RemoveRemoteUserRole(c.scope.groupContext(ctx), who, ref, remoteUserID)
}

package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/ops"
)

// GroupsClient manages permission groups, memberships and custom roles.
//
// A persona is a type of permission group (channel, org, merchant); a group is
// one instance of it, addressed by ID; root is the persona with exactly one
// group, the whole site. Reads take no identity: the host is the trust
// boundary. A tenant view (ForTenant) reads, deletes and purges only its
// tenant's groups (and reads root); another tenant's is iam.ErrGroupNotFound,
// or absent from a list.
type GroupsClient struct {
	scope *clientScope
}

// Groups returns the permission groups, memberships and custom roles sub-client.
func (a *Client) Groups() *GroupsClient { return &GroupsClient{scope: &a.scope} }

// Groups returns the permission groups sub-client scoped to this tenant.
func (t *TenantClient) Groups() *GroupsClient { return &GroupsClient{scope: &t.scope} }

// Get reads one group, a soft-deleted one included, with DeletedAt set.
// Absence is iam.ErrGroupNotFound.
func (c *GroupsClient) Get(ctx context.Context, ref iam.GroupRef) (iam.Group, error) {
	return c.scope.engine.Group(c.scope.groupContext(ctx), ref)
}

// GetMany reads any number of groups by id, soft-deleted ones included.
// Unknown ids are absent.
func (c *GroupsClient) GetMany(ctx context.Context, ids []string) (map[string]iam.Group, error) {
	return c.scope.engine.Groups(c.scope.groupContext(ctx), ids)
}

// List lists the groups of a persona, oldest first, a page at a time.
func (c *GroupsClient) List(ctx context.Context, q iam.GroupQuery) (iam.ListPage[iam.Group], error) {
	return c.scope.engine.ListGroups(c.scope.groupContext(ctx), q)
}

// Create creates a group of a declared persona. g.Owner, when set, must be a
// live account (not banned or deleted); it becomes the new group's owner. With
// g.ID it is idempotent: creating a live group of the same persona returns it
// unchanged, while a deleted group or one of another persona under that id is
// iam.ErrGroupConflict. Use Client.InTx(tx).CreateGroup to commit with host rows.
func (c *GroupsClient) Create(ctx context.Context, g iam.NewGroup) (iam.Group, error) {
	return c.scope.engine.CreateGroup(c.scope.operationContext(ctx), g)
}

// Delete soft-deletes a group: it stops resolving and granting at once, while
// its rows stay until Purge. Deleting a deleted group is a no-op.
func (c *GroupsClient) Delete(ctx context.Context, ref iam.GroupRef) error {
	return c.scope.engine.DeleteGroup(c.scope.groupContext(ctx), ref)
}

// Purge permanently deletes a group, live or soft-deleted, with every role,
// API key, invitation and application in it. Purging an unknown group is a
// no-op.
func (c *GroupsClient) Purge(ctx context.Context, ref iam.GroupRef) error {
	return c.scope.engine.PurgeGroup(c.scope.groupContext(ctx), ref)
}

// SetRole makes subject hold role in ref, replacing the role it holds. Holding
// role already changes nothing. Every role mutation is checked by the engine:
// a user subject needs <persona>:members:manage, an application subject
// <persona>:credentials:manage, and the identity must cover every role it
// grants or takes away. iam.SystemIdentity() skips those rules; the last usable
// owner and MFA-required roles bind everyone.
func (c *GroupsClient) SetRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role) (iam.GroupMember, error) {
	return c.scope.engine.SetGroupRole(c.scope.groupContext(ctx), who, ref, subject, role)
}

// RemoveMember takes subject's role in ref away; removing a non-member changes
// nothing.
func (c *GroupsClient) RemoveMember(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject) error {
	return c.scope.engine.RemoveGroupMember(c.scope.groupContext(ctx), who, ref, subject)
}

// RemoveMemberIfRole removes subject from ref only while it holds role: a
// guard against a concurrent re-role.
func (c *GroupsClient) RemoveMemberIfRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role) error {
	return c.scope.engine.RemoveGroupMember(c.scope.groupContext(ctx), who, ref, subject, ops.IfRole(role))
}

// EnsureUserRole makes the account u names hold role in group, and is safe to
// call on every boot. With no account for the email or phone, it creates one
// without credentials and with the contact unverified: only a proof of that
// contact (a password reset or a passwordless sign-in) can ever sign in to it,
// and that proof verifies it. An existing account is used when u is its id,
// when the contact is verified, or when it already holds role, the group's
// owner role, or a role covering role (a re-run, including on the account an
// earlier call created). Any other account gets iam.ErrContactNotVerified, so
// a pre-registered account is never adopted. A username never finds one.
func (c *GroupsClient) EnsureUserRole(ctx context.Context, group iam.GroupRef, u iam.UserRef, role iam.Role) (iam.User, error) {
	return c.scope.engine.EnsureUserRole(c.scope.operationContext(ctx), group, u, role)
}

// Members lists the subjects holding a role in a group, a page at a time.
func (c *GroupsClient) Members(ctx context.Context, ref iam.GroupRef, q iam.MemberQuery) (iam.ListPage[iam.GroupMember], error) {
	return c.scope.engine.ListGroupMembers(c.scope.groupContext(ctx), ref, q)
}

// Memberships lists the live groups a subject holds a role in, a page at a
// time.
func (c *GroupsClient) Memberships(ctx context.Context, subject iam.Subject, page iam.PageRequest) (iam.ListPage[iam.Membership], error) {
	return c.scope.engine.ListMemberships(c.scope.groupContext(ctx), subject, page)
}

// Roles returns the direct role of each subject holding one in the group, for
// any number of subjects. Subjects without a role are absent.
func (c *GroupsClient) Roles(ctx context.Context, ref iam.GroupRef, subjects []iam.Subject) (map[iam.Subject]iam.Role, error) {
	return c.scope.engine.GroupRoles(c.scope.groupContext(ctx), ref, subjects)
}

// CreateRole defines a custom role in the group. A name it already uses is
// iam.ErrRoleExists; past iam.MaxGroupRoles, iam.ErrRoleLimitReached.
func (c *GroupsClient) CreateRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, r iam.NewGroupRole) (iam.GroupRole, error) {
	return c.scope.engine.CreateGroupRole(c.scope.groupContext(ctx), who, ref, r)
}

// UpdateRole replaces what a custom role grants. While the role is held it
// also takes <persona>:members:manage (members or invitations hold it) or
// <persona>:credentials:manage (API keys or applications do); afterwards the
// credentials whose issuers no longer cover their role are revoked. A declared
// role is iam.ErrRoleNotEditable.
func (c *GroupsClient) UpdateRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, u iam.GroupRoleUpdate) (iam.GroupRole, error) {
	return c.scope.engine.UpdateGroupRole(c.scope.groupContext(ctx), who, ref, role, u)
}

// DeleteRole deletes a custom role, under UpdateRole's authority, after taking
// it from every holder: members and applications lose it and the API keys and
// invitations carrying it are revoked. Deleting a role the group does not
// define changes nothing.
func (c *GroupsClient) DeleteRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role) error {
	return c.scope.engine.DeleteGroupRole(c.scope.groupContext(ctx), who, ref, role)
}

// GetRole returns one role assignable in the group; any other is
// iam.ErrRoleNotFound.
func (c *GroupsClient) GetRole(ctx context.Context, ref iam.GroupRef, role iam.Role) (iam.GroupRole, error) {
	return c.scope.engine.GroupRole(c.scope.groupContext(ctx), ref, role)
}

// ListRoles returns the roles assignable in the group: those its persona
// declares, then the custom roles it defines, by name.
func (c *GroupsClient) ListRoles(ctx context.Context, ref iam.GroupRef) ([]iam.GroupRole, error) {
	return c.scope.engine.ListGroupRoles(c.scope.groupContext(ctx), ref)
}

// Can reports whether identity holds perm in the group, checked live: a banned
// or deleted user, a revoked key, an unknown group or an identity bound to
// another group is false. An identity built from a token (verify's gates) is
// bound to its session: once that session or device key is revoked, Can is
// iam.ErrSessionRevoked. An unregistered perm is iam.ErrUnknownPermission,
// never a silent false.
func (a *Client) Can(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return a.scope.engine.Can(a.scope.operationContext(ctx), who, ref, perm)
}

// Can is Client.Can for this TenantClient.
func (t *TenantClient) Can(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return t.scope.engine.Can(t.scope.operationContext(ctx), who, ref, perm)
}

// CanDirect is Can restricted to grants assigned directly in ref. It excludes
// inherited root roles while keeping credential ceilings, group binding and
// live account/session checks. API keys retain their own group's role.
func (a *Client) CanDirect(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return a.scope.engine.CanDirect(a.scope.operationContext(ctx), who, ref, perm)
}

// CanDirect is Client.CanDirect for this TenantClient.
func (t *TenantClient) CanDirect(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return t.scope.engine.CanDirect(t.scope.operationContext(ctx), who, ref, perm)
}

// CanBatch evaluates any number of (group, perm, direct) checks in one batched
// authority read, sharing any request-scoped memo attached to ctx so uncached
// target groups are resolved in a single DB round-trip. Results align 1:1 with
// checks and match Can / CanDirect semantics.
func (a *Client) CanBatch(ctx context.Context, who auth.Identity, checks []iam.PermissionCheck) ([]bool, error) {
	return a.scope.engine.CanBatch(a.scope.operationContext(ctx), who, checks)
}

// CanBatch is Client.CanBatch for this TenantClient.
func (t *TenantClient) CanBatch(ctx context.Context, who auth.Identity, checks []iam.PermissionCheck) ([]bool, error) {
	return t.scope.engine.CanBatch(t.scope.operationContext(ctx), who, checks)
}

// AssignedGroupIDs returns the live group IDs where who directly holds any role
// assignment (O(subject's own assignments)), respecting live session/account
// checks and credential group bindings.
func (a *Client) AssignedGroupIDs(ctx context.Context, who auth.Identity) ([]string, error) {
	return a.scope.engine.AssignedGroupIDs(a.scope.groupContext(ctx), who)
}

// AssignedGroupIDs is Client.AssignedGroupIDs scoped to this TenantClient's
// tenant view (plus root).
func (t *TenantClient) AssignedGroupIDs(ctx context.Context, who auth.Identity) ([]string, error) {
	return t.scope.engine.AssignedGroupIDs(t.scope.groupContext(ctx), who)
}

// EffectivePermissions returns identity's effective grant patterns per group id
// (globs verbatim, matched with iam.Perm.Covers), for any number of groups.
// Groups granting nothing are absent.
func (a *Client) EffectivePermissions(ctx context.Context, who auth.Identity, refs []iam.GroupRef) (map[string][]iam.Perm, error) {
	return a.scope.engine.EffectivePermissions(a.scope.operationContext(ctx), who, refs)
}

// EffectivePermissions is Client.EffectivePermissions for this TenantClient.
func (t *TenantClient) EffectivePermissions(ctx context.Context, who auth.Identity, refs []iam.GroupRef) (map[string][]iam.Perm, error) {
	return t.scope.engine.EffectivePermissions(t.scope.operationContext(ctx), who, refs)
}

// KnownPermission reports whether perm is registered in a persona catalog of
// Config.Roles, AuthKit's built-ins included.
func (a *Client) KnownPermission(perm iam.Perm) bool { return a.scope.engine.KnownPermission(perm) }

// KnownPermission is Client.KnownPermission for this TenantClient.
func (t *TenantClient) KnownPermission(perm iam.Perm) bool {
	return t.scope.engine.KnownPermission(perm)
}

// Names read at run time (a request parameter, a config file, a stored row
// of the host's) become typed values only through the schema.

// Persona resolves a persona name: iam.ErrUnknownGroupPersona unless
// Config.Roles declares it (root always is).
func (a *Client) Persona(name string) (iam.Persona, error) { return a.scope.engine.Persona(name) }

// Permission resolves a concrete permission: iam.ErrUnknownPermission unless
// it is registered.
func (a *Client) Permission(text string) (iam.Perm, error) { return a.scope.engine.Permission(text) }

// Role resolves role text `<persona>:<name>` (`channel:moderator`), the one
// text form of a role: a declared role, a persona's owner role or a custom
// role name (`channel:custom-helper`) of a persona with CustomRoles, else
// iam.ErrRoleNotAssignable. Whether a group defines a custom role is checked
// where it is used.
func (a *Client) Role(text string) (iam.Role, error) { return a.scope.engine.Role(text) }

// RolePermissions returns role's grants in Config.Roles, includes flattened:
// permissions and patterns (`channel:*`), matched with iam.Perm.Covers. A
// role the catalog does not declare is iam.ErrRoleNotAssignable
// (iam.ErrUnknownGroupPersona for an undeclared persona); a custom role's are
// its group's (Groups().GetRole).
func (a *Client) RolePermissions(role iam.Role) ([]iam.Perm, error) {
	return a.scope.engine.RolePermissions(role)
}

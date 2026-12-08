package authkit

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
)

// Permission groups, roles and permission checks.

// Roles. Every mutation takes an auth.Identity and is checked by the engine: a
// user subject needs <persona>:members:manage, an application subject
// <persona>:credentials:manage, and the identity must cover every role it grants
// or takes away. iam.SystemIdentity() skips those rules; the last usable owner
// and MFA-required roles bind everyone. A subject holds at most one role in a
// group.

// SetGroupRole makes subject hold role in ref, replacing the role it holds.
// Holding role already changes nothing.
func (a *Client) SetGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role, opts ...Option) (iam.GroupMember, error) {
	return a.engine.SetGroupRole(a.groupContext(ctx), who, ref, subject, role, opts...)
}

// RemoveGroupMember takes subject's role in ref away; removing a non-member
// changes nothing. With IfRole, a subject holding another role keeps it.
func (a *Client) RemoveGroupMember(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, opts ...Option) error {
	return a.engine.RemoveGroupMember(a.groupContext(ctx), who, ref, subject, opts...)
}

// GroupRoles returns the direct role of each subject holding one in the group,
// for any number of subjects. Subjects without a role are absent.
func (a *Client) GroupRoles(ctx context.Context, ref iam.GroupRef, subjects []iam.Subject) (map[iam.Subject]iam.Role, error) {
	return a.engine.GroupRoles(a.groupContext(ctx), ref, subjects)
}

// Custom roles. A group of a persona declared with CustomRoles defines roles of
// its own, `<persona>:custom-<name>`, held only in that group and assigned
// like declared ones. Checks read them live: a change applies at the next
// request. Defining or changing one takes <persona>:roles:manage and covering
// every permission it grants, before and after.

// ListGroupRoles returns the roles assignable in the group: those its
// persona declares, then the custom roles it defines, by name.
func (a *Client) ListGroupRoles(ctx context.Context, ref iam.GroupRef) ([]iam.GroupRole, error) {
	return a.engine.ListGroupRoles(a.groupContext(ctx), ref)
}

// GroupRole returns one role assignable in the group; any other is
// iam.ErrRoleNotFound.
func (a *Client) GroupRole(ctx context.Context, ref iam.GroupRef, role iam.Role) (iam.GroupRole, error) {
	return a.engine.GroupRole(a.groupContext(ctx), ref, role)
}

// CreateGroupRole defines a custom role in the group. A name it already uses
// is iam.ErrRoleExists; past iam.MaxGroupRoles, iam.ErrRoleLimitReached.
func (a *Client) CreateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, r iam.NewGroupRole, opts ...Option) (iam.GroupRole, error) {
	return a.engine.CreateGroupRole(a.groupContext(ctx), who, ref, r, opts...)
}

// UpdateGroupRole replaces what a custom role grants. While the role is held
// it also takes <persona>:members:manage (members or invitations hold it) or
// <persona>:credentials:manage (API keys or applications do); afterwards the
// credentials whose issuers no longer cover their role are revoked. A
// declared role is iam.ErrRoleNotEditable.
func (a *Client) UpdateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, u iam.GroupRoleUpdate, opts ...Option) (iam.GroupRole, error) {
	return a.engine.UpdateGroupRole(a.groupContext(ctx), who, ref, role, u, opts...)
}

// DeleteGroupRole deletes a custom role, under UpdateGroupRole's authority,
// after taking it from every holder: members and applications lose it and
// the API keys and invitations carrying it are revoked. Deleting a role the
// group does not define changes nothing.
func (a *Client) DeleteGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, opts ...Option) error {
	return a.engine.DeleteGroupRole(a.groupContext(ctx), who, ref, role, opts...)
}

// Groups. A persona is a type of permission group (channel, org, merchant); a
// group is one instance of it, addressed by ID; root is the persona with
// exactly one group, the whole site. Reads take no identity: the host is the
// trust boundary. A tenant view (ForTenant) reads, deletes and purges only its
// tenant's groups (and reads root); another tenant's is iam.ErrGroupNotFound,
// or absent from a list.

// Group reads one group, a soft-deleted one included, with DeletedAt set.
// Absence is iam.ErrGroupNotFound.
func (a *Client) Group(ctx context.Context, ref iam.GroupRef) (iam.Group, error) {
	return a.engine.Group(a.groupContext(ctx), ref)
}

// Groups reads any number of groups by id, soft-deleted ones included.
// Unknown ids are absent.
func (a *Client) Groups(ctx context.Context, ids []string) (map[string]iam.Group, error) {
	return a.engine.Groups(a.groupContext(ctx), ids)
}

// ListGroups lists the groups of a persona, oldest first, a page at a time.
func (a *Client) ListGroups(ctx context.Context, q iam.GroupQuery) (iam.ListPage[iam.Group], error) {
	return a.engine.ListGroups(a.groupContext(ctx), q)
}

// ListGroupMembers lists the subjects holding a role in a group, a page at a
// time. InTx reads the host transaction's own writes without another connection.
func (a *Client) ListGroupMembers(ctx context.Context, ref iam.GroupRef, q iam.MemberQuery, opts ...Option) (iam.ListPage[iam.GroupMember], error) {
	return a.engine.ListGroupMembers(a.groupContext(ctx), ref, q, opts...)
}

// ListMemberships lists the live groups a subject holds a role in, a page at
// a time.
func (a *Client) ListMemberships(ctx context.Context, s iam.Subject, p iam.PageRequest) (iam.ListPage[iam.Membership], error) {
	return a.engine.ListMemberships(a.groupContext(ctx), s, p)
}

// Group lifecycle. A group guards an entity of your app (a channel); the app
// owns that entity and its data, and stores the group's ID or keys the group
// by an id of its own (NewGroup.ID). These are host operations: your code
// decides who may create or delete one, checking its own permissions first,
// so they take no identity. Pass InTx to create or delete the group in the same
// transaction as your own row.

// CreateGroup creates a group of a declared persona. g.Owner, when set, must
// be a live account (not banned or deleted); it becomes the new
// group's owner. With g.ID it is idempotent: creating a live group of the
// same persona returns it unchanged, while a deleted group or one of another
// persona under that id is iam.ErrGroupConflict.
func (a *Client) CreateGroup(ctx context.Context, g iam.NewGroup, opts ...Option) (iam.Group, error) {
	return a.engine.CreateGroup(a.operationContext(ctx), g, opts...)
}

// DeleteGroup soft-deletes a group: it stops resolving and granting at once,
// while its rows stay until PurgeGroup. Deleting a deleted group is a no-op.
func (a *Client) DeleteGroup(ctx context.Context, ref iam.GroupRef, opts ...Option) error {
	return a.engine.DeleteGroup(a.groupContext(ctx), ref, opts...)
}

// PurgeGroup permanently deletes a group, live or soft-deleted, with every
// role, API key, invitation and application in it. Purging an unknown group
// is a no-op.
func (a *Client) PurgeGroup(ctx context.Context, ref iam.GroupRef, opts ...Option) error {
	return a.engine.PurgeGroup(a.groupContext(ctx), ref, opts...)
}

// Can reports whether identity holds perm in the group, checked live: a banned
// or deleted user, a revoked key, an unknown group or an identity bound to
// another group is false. An identity built from a token
// (verify's gates) is bound to its session: once that session or
// device key is revoked, Can is iam.ErrSessionRevoked. An unregistered perm is
// iam.ErrUnknownPermission, never a silent false.
func (a *Client) Can(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return a.engine.Can(a.operationContext(ctx), who, ref, perm)
}

// CanDirect is Can restricted to grants assigned directly in ref. It excludes
// inherited root roles while keeping credential ceilings, group binding and
// live account/session checks. API keys retain their own group's role.
func (a *Client) CanDirect(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return a.engine.CanDirect(a.operationContext(ctx), who, ref, perm)
}

// EffectivePermissions returns identity's effective grant patterns per group id
// (globs verbatim, glob-match with iam.Perm.Matches), for any number of groups.
// Groups granting nothing are absent.
func (a *Client) EffectivePermissions(ctx context.Context, who auth.Identity, refs []iam.GroupRef) (map[string][]iam.Perm, error) {
	return a.engine.EffectivePermissions(a.operationContext(ctx), who, refs)
}

// KnownPermission reports whether perm is registered in a persona catalog of
// Config.Roles, AuthKit's built-ins included.
func (a *Client) KnownPermission(perm iam.Perm) bool { return a.engine.KnownPermission(perm) }

// Names read at run time (a request parameter, a config file, a stored row
// of the host's) become typed values only through the schema.

// Persona resolves a persona name: iam.ErrUnknownGroupPersona unless
// Config.Roles declares it (root always is).
func (a *Client) Persona(name string) (iam.Persona, error) { return a.engine.Persona(name) }

// Permission resolves a concrete permission: iam.ErrUnknownPermission unless
// it is registered.
func (a *Client) Permission(text string) (iam.Perm, error) { return a.engine.Permission(text) }

// Role resolves role text `<persona>:<name>` (`channel:moderator`), the one
// text form of a role: a declared role, a persona's owner role or a custom
// role name (`channel:custom-helper`) of a persona with CustomRoles, else
// iam.ErrRoleNotAssignable. Whether a group defines a custom role is checked
// where it is used.
func (a *Client) Role(text string) (iam.Role, error) { return a.engine.Role(text) }

// RolePermissions returns role's grants in Config.Roles, includes flattened:
// permissions and patterns (`channel:*`), matched with iam.Perm.Matches. A
// role the catalog does not declare is iam.ErrRoleNotAssignable
// (iam.ErrUnknownGroupPersona for an undeclared persona); a custom role's
// are its group's (GroupRole).
func (a *Client) RolePermissions(role iam.Role) ([]iam.Perm, error) {
	return a.engine.RolePermissions(role)
}

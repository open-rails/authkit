package httpapi

import (
	"net/http"
	"strings"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/rbac"
)

// Group-management routes live under /groups/{group_id} and are gated by a
// built-in permission of the addressed group's persona (`<persona>:members:
// manage`, ...). A route whose capability no persona enables is not mounted
// (404); a group whose persona lacks it is refused like an unknown group.

// groupRoute declares one group-management endpoint's availability, permission
// requirement, mutation/step-up policy, and handler without enum switch tables.
type groupRoute struct {
	available       func(rbac.Persona) bool
	perms           func(rbac.Persona) []iam.Perm
	mutates         bool
	signInFresh     bool
	allowRootInvite bool
	handle          func(*Service, http.ResponseWriter, *http.Request, iam.Group, auth.Identity)
}

func (gr groupRoute) catalogPermission() string {
	const placeholder = "persona"
	perm := gr.perms(rbac.Persona{Name: ident.Persona(placeholder)})[0].String()
	return "<persona>" + strings.TrimPrefix(perm, placeholder)
}

func anyPersona(rbac.Persona) bool          { return true }
func hasAPIKeys(p rbac.Persona) bool        { return p.APIKeys }
func hasCustomRoles(p rbac.Persona) bool    { return p.CustomRoles }
func hasOAuthClients(p rbac.Persona) bool   { return p.OAuthClients }
func hasRemoteApps(p rbac.Persona) bool     { return p.RemoteApplications }

func permsMembersRead(p rbac.Persona) []iam.Perm  { return []iam.Perm{ident.MembersRead(p.Name)} }
func permsMembersManage(p rbac.Persona) []iam.Perm { return []iam.Perm{ident.MembersManage(p.Name)} }
func permsRolesManage(p rbac.Persona) []iam.Perm   { return []iam.Perm{ident.RolesManage(p.Name)} }
func permsCredentialsRead(p rbac.Persona) []iam.Perm {
	return []iam.Perm{ident.CredentialsRead(p.Name)}
}
func permsCredentialsManage(p rbac.Persona) []iam.Perm {
	return []iam.Perm{ident.CredentialsManage(p.Name)}
}
func permsRolesRead(p rbac.Persona) []iam.Perm {
	if p.CustomRoles {
		return []iam.Perm{ident.MembersRead(p.Name), ident.RolesRead(p.Name)}
	}
	return []iam.Perm{ident.MembersRead(p.Name)}
}
func permsInvitationsManage(p rbac.Persona) []iam.Perm {
	if p.Name == iam.RootPersona() || p.Name == iam.TenantPersona() {
		return []iam.Perm{ident.MembersManage(p.Name), ident.Perm(p.Name.String() + ":users:invite")}
	}
	return []iam.Perm{ident.MembersManage(p.Name)}
}

func groupReadHandle(fn func(*Service, http.ResponseWriter, *http.Request, iam.Group)) func(*Service, http.ResponseWriter, *http.Request, iam.Group, auth.Identity) {
	return func(s *Service, w http.ResponseWriter, r *http.Request, g iam.Group, _ auth.Identity) {
		fn(s, w, r, g)
	}
}

func groupIDHandle(fn func(*Service, http.ResponseWriter, *http.Request, iam.Group, auth.Identity, string)) func(*Service, http.ResponseWriter, *http.Request, iam.Group, auth.Identity) {
	return func(s *Service, w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity) {
		fn(s, w, r, g, who, r.PathValue("id"))
	}
}

var (
	routeGroupMembersList = groupRoute{available: anyPersona, perms: permsMembersRead, handle: groupReadHandle((*Service).groupMembersList)}
	routeGroupMemberSet   = groupRoute{available: anyPersona, perms: permsMembersManage, mutates: true, handle: (*Service).groupMemberSet}
	routeGroupMemberRem   = groupRoute{available: anyPersona, perms: permsMembersManage, mutates: true, handle: (*Service).groupMemberRemove}
	routeGroupRolesList   = groupRoute{available: anyPersona, perms: permsRolesRead, handle: groupReadHandle((*Service).groupRolesList)}
	routeGroupRoleGet     = groupRoute{available: anyPersona, perms: permsRolesRead, handle: groupReadHandle((*Service).groupRoleGet)}
	routeGroupRoleCreate  = groupRoute{available: hasCustomRoles, perms: permsRolesManage, mutates: true, handle: (*Service).groupRoleCreate}
	routeGroupRoleUpdate  = groupRoute{available: hasCustomRoles, perms: permsRolesManage, mutates: true, handle: (*Service).groupRoleUpdate}
	routeGroupRoleDelete  = groupRoute{available: hasCustomRoles, perms: permsRolesManage, mutates: true, handle: (*Service).groupRoleDelete}
	routeGroupInvitesList = groupRoute{available: anyPersona, perms: permsMembersRead, handle: groupReadHandle((*Service).groupInvitationsList)}
	routeGroupInviteAdd   = groupRoute{available: anyPersona, perms: permsInvitationsManage, mutates: true, allowRootInvite: true, handle: (*Service).groupInvitationCreate}
	routeGroupInviteRem   = groupRoute{available: anyPersona, perms: permsInvitationsManage, mutates: true, allowRootInvite: true, handle: groupIDHandle((*Service).groupInvitationRevoke)}
	routeGroupOAuthList   = groupRoute{available: hasOAuthClients, perms: permsCredentialsRead, handle: groupReadHandle((*Service).groupOAuthClientsList)}
	routeGroupOAuthGet    = groupRoute{available: hasOAuthClients, perms: permsCredentialsRead, handle: groupReadHandle((*Service).groupOAuthClientGet)}
	routeGroupOAuthCreate = groupRoute{available: hasOAuthClients, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupOAuthClientCreate}
	routeGroupOAuthUpdate = groupRoute{available: hasOAuthClients, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupOAuthClientUpdate}
	routeGroupOAuthSecret = groupRoute{available: hasOAuthClients, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupOAuthClientSecret}
	routeGroupOAuthDelete = groupRoute{available: hasOAuthClients, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupOAuthClientDelete}
	routeGroupAPIKeysList = groupRoute{available: hasAPIKeys, perms: permsCredentialsRead, handle: groupReadHandle((*Service).groupAPIKeyList)}
	routeGroupAPIKeyMint  = groupRoute{available: hasAPIKeys, perms: permsCredentialsManage, mutates: true, handle: (*Service).groupAPIKeyMint}
	routeGroupAPIKeyRev   = groupRoute{available: hasAPIKeys, perms: permsCredentialsManage, mutates: true, handle: groupIDHandle((*Service).groupAPIKeyRevoke)}
	routeGroupAppsList    = groupRoute{available: hasRemoteApps, perms: permsCredentialsRead, handle: groupReadHandle((*Service).groupRemoteAppsList)}
	routeGroupAppCreate   = groupRoute{available: hasRemoteApps, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupRemoteAppCreate}
	routeGroupAppUpdate   = groupRoute{available: hasRemoteApps, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupRemoteAppUpdate}
	routeGroupAppDelete   = groupRoute{available: hasRemoteApps, perms: permsCredentialsManage, mutates: true, signInFresh: true, handle: (*Service).groupRemoteAppDelete}
)

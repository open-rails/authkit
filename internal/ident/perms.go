package ident

import "github.com/open-rails/authkit/iam"

// The built-in permissions of every persona, and the root permissions every
// deployment registers. Hosts get them from authkit.NewRoles
// (rbac.Channel.Members.Read); these serve AuthKit's own code, which knows a
// persona only at run time.

// MembersRead gates listing a group's members and its role catalog.
func MembersRead(p iam.Persona) iam.Perm { return Perm(p.String() + ":members:read") }

// MembersManage gates adding, removing and re-roling members and invitations.
func MembersManage(p iam.Persona) iam.Perm { return Perm(p.String() + ":members:manage") }

// CredentialsRead gates listing API keys. Registered only for personas with
// API keys or remote applications.
func CredentialsRead(p iam.Persona) iam.Perm { return Perm(p.String() + ":credentials:read") }

// CredentialsManage gates creating, revoking and re-roling API keys and
// remote applications. Registered with CredentialsRead.
func CredentialsManage(p iam.Persona) iam.Perm { return Perm(p.String() + ":credentials:manage") }

// DirectoryRead gates reading the group's directory of its remote
// applications' users over SCIM. Registered only for personas with remote
// applications.
func DirectoryRead(p iam.Persona) iam.Perm { return Perm(p.String() + ":directory:read") }

// DirectoryManage gates provisioning that directory over SCIM. Registered
// with DirectoryRead.
func DirectoryManage(p iam.Persona) iam.Perm { return Perm(p.String() + ":directory:manage") }

// RolesRead gates reading what the group's roles grant. Registered only for
// personas whose groups define custom roles.
func RolesRead(p iam.Persona) iam.Perm { return Perm(p.String() + ":roles:read") }

// RolesManage gates creating, changing and deleting the group's custom roles.
// Registered with RolesRead.
func RolesManage(p iam.Persona) iam.Perm { return Perm(p.String() + ":roles:manage") }

// The intrinsic root permissions gating AuthKit's account administration.
var (
	RootUsersRead   = Perm("root:users:read")   // list and read accounts and their sign-ins
	RootUsersBan    = Perm("root:users:ban")    // ban / unban an account
	RootUsersDelete = Perm("root:users:delete") // soft-delete and restore an account; release a reserved name
	RootUsersManage = Perm("root:users:manage") // edit another account, revoke its sessions
	RootUsersInvite = Perm("root:users:invite") // invite someone to create an account
)

// The root permissions gating the tenant directory. Unlike the account
// permissions, the tenant persona has no counterpart.
var (
	RootTenantsRead   = Perm("root:tenants:read")   // look tenants up by ID, name or former name
	RootTenantsManage = Perm("root:tenants:manage") // create and rename tenants
)

// IntrinsicRootPermissions are the account permissions every deployment
// registers on root besides the members built-ins, and on the tenant persona
// as tenant:users:*.
func IntrinsicRootPermissions() []iam.Perm {
	return []iam.Perm{RootUsersRead, RootUsersBan, RootUsersDelete, RootUsersManage, RootUsersInvite}
}

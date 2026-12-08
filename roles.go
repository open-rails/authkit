package authkit

import "github.com/open-rails/authkit/config"

// The permission model's builder, defined in package config.
type (
	// Roles is the app's permission model: its personas, their permissions
	// and their roles. Declare it once and pass it as Config.Roles.
	Roles           = config.Roles
	PersonaDef      = config.PersonaDef
	RootDef         = config.RootDef
	TenantDef       = config.TenantDef
	Resource        = config.Resource
	MemberPerms     = config.MemberPerms
	CredentialPerms = config.CredentialPerms
	DirectoryPerms  = config.DirectoryPerms
	RolePerms       = config.RolePerms
	UserPerms       = config.UserPerms
	TenantPerms     = config.TenantPerms
	PersonaOption   = config.PersonaOption
)

// Persona capabilities.
const (
	// APIKeys mounts the group API-key routes. It registers Credentials.
	APIKeys = config.APIKeys
	// RemoteApplications lets the persona's groups control remote
	// applications. It registers Credentials.
	RemoteApplications = config.RemoteApplications
	// CustomRoles lets the persona's groups define roles of their own. It
	// registers Roles.
	CustomRoles = config.CustomRoles
	// OAuthClients lets the persona's groups register OAuth clients that
	// sign their users in, with consent. It registers Credentials.
	OAuthClients = config.OAuthClients
)

// NewRoles starts a permission model holding the built-in root and tenant
// personas; opts switch on capabilities (APIKeys, RemoteApplications,
// CustomRoles, OAuthClients) for both Root and Tenant.
func NewRoles(opts ...PersonaOption) *Roles { return config.NewRoles(opts...) }

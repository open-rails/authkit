package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/rbac"
)

// Roles is the app's permission model: its personas, their permissions and
// their roles. Every declaration returns a typed value (iam.Persona, iam.Perm,
// iam.Role) that the app then passes to AuthKit, so a misspelled name is a
// compile error, not a silent deny. Declare it once, typically in a
// package-level var block, and pass it as Config.Roles. New reads it and
// reports every declaration error; changes after New have no effect.
//
// A persona is a type of permission group (channel, org, merchant). A
// permission group is one instance of a persona, created at run time by the
// host (Client.CreateGroup) for an entity of its own, such as the channel
// /c/golang. root is the persona with exactly one group, the whole site; it
// always exists. A permission is `<persona>:<resource>:<action>`; `*` may
// replace the action (`channel:posts:*`) or everything after the persona
// (`channel:*`, the owner).
type Roles struct {
	// Root is the persona with exactly one group, the whole site. A role held
	// on root applies in every group and may hold any persona's permissions.
	Root     *RootDef
	Tenant   *TenantDef
	personas []*PersonaDef
	roles    []rbac.RoleSpec
	errs     []error
}

// NewRoles starts a permission model holding the built-in root and tenant
// personas; opts switch on capabilities (APIKeys, RemoteApplications,
// CustomRoles, OAuthClients) for both Root and Tenant.
func NewRoles(opts ...PersonaOption) *Roles {
	r := &Roles{}
	r.Root = &RootDef{PersonaDef: r.persona(iam.RootPersona(), opts)}
	r.Root.Users = UserPerms{
		Resource: r.Root.Resource("users"),
		Read:     ident.RootUsersRead,
		Ban:      ident.RootUsersBan,
		Delete:   ident.RootUsersDelete,
		Manage:   ident.RootUsersManage,
		Invite:   ident.RootUsersInvite,
	}
	r.Root.Tenants = TenantPerms{
		Resource: r.Root.Resource("tenants"),
		Read:     ident.RootTenantsRead,
		Manage:   ident.RootTenantsManage,
	}
	r.Tenant = &TenantDef{PersonaDef: r.persona(iam.TenantPersona(), opts)}
	r.Tenant.Users = UserPerms{
		Resource: r.Tenant.Resource("users"),
		Read:     ident.Perm("tenant:users:read"),
		Ban:      ident.Perm("tenant:users:ban"),
		Delete:   ident.Perm("tenant:users:delete"),
		Manage:   ident.Perm("tenant:users:manage"),
		Invite:   ident.Perm("tenant:users:invite"),
	}
	return r
}

// PersonaOption switches on a persona capability.
type PersonaOption uint8

const (
	// APIKeys mounts the group API-key routes. It registers Credentials.
	APIKeys PersonaOption = iota + 1
	// RemoteApplications lets the persona's groups control remote
	// applications (Client.UpsertRemoteApplication). It registers Credentials.
	RemoteApplications
	// CustomRoles lets the persona's groups define roles of their own
	// (Client.CreateGroupRole). It registers Roles.
	CustomRoles
	// OAuthClients lets the persona's groups register OAuth clients that
	// sign their users in here, with their consent
	// (Client.CreateGroupOAuthClient). It registers Credentials.
	OAuthClients
)

// Persona declares a persona and returns its definition. name is the first
// segment of every permission of its groups: `[a-z][a-z0-9-]*`.
func (r *Roles) Persona(name string, opts ...PersonaOption) *PersonaDef {
	p := ident.Persona(name)
	switch {
	case p.IsZero():
		r.errorf("persona %q: name must match [a-z][a-z0-9-]*", name)
	case p == iam.RootPersona():
		r.errorf("persona %q always exists: use Roles.Root", name)
	case p == iam.TenantPersona():
		r.errorf("persona %q always exists: use Roles.Tenant", name)
	default:
		for _, d := range r.personas {
			if d.Persona == p {
				r.errorf("persona %q declared twice", name)
			}
		}
	}
	return r.persona(p, opts)
}

func (r *Roles) persona(p iam.Persona, opts []PersonaOption) *PersonaDef {
	d := &PersonaDef{Persona: p, Owner: p.OwnerRole(), model: r, spec: rbac.PersonaSpec{Name: p}, declared: map[iam.Perm]bool{}}
	for _, o := range opts {
		switch o {
		case APIKeys:
			d.spec.APIKeys = true
		case RemoteApplications:
			d.spec.RemoteApplications = true
		case CustomRoles:
			d.spec.CustomRoles = true
		case OAuthClients:
			d.spec.OAuthClients = true
		default:
			r.errorf("persona %q: unknown option %d", p, o)
		}
	}
	d.Members = MemberPerms{Resource: d.Resource("members"), Read: ident.MembersRead(p), Manage: ident.MembersManage(p)}
	d.Credentials = CredentialPerms{Resource: d.Resource("credentials"), Read: ident.CredentialsRead(p), Manage: ident.CredentialsManage(p)}
	d.Directory = DirectoryPerms{Resource: d.Resource("directory"), Read: ident.DirectoryRead(p), Manage: ident.DirectoryManage(p)}
	d.Roles = RolePerms{Resource: d.Resource("roles"), Read: ident.RolesRead(p), Manage: ident.RolesManage(p)}
	r.personas = append(r.personas, d)
	return d
}

func (r *Roles) errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf(format, args...))
}

// PersonaDef is one declared persona: the permissions and roles of its
// groups. AuthKit registers the built-in permission fields: Members always,
// Credentials with APIKeys, RemoteApplications or OAuthClients, Directory with
// RemoteApplications, Roles with CustomRoles. A role holding one that is not
// registered fails New.
type PersonaDef struct {
	Persona iam.Persona
	// Owner is the role every persona has: it holds All(). Root's also holds
	// every other persona's All(). A group's creator can be seeded with it
	// (iam.NewGroup.Owner).
	Owner       iam.Role
	Members     MemberPerms
	Credentials CredentialPerms
	Directory   DirectoryPerms
	Roles       RolePerms

	model    *Roles
	spec     rbac.PersonaSpec
	declared map[iam.Perm]bool
}

// Permission declares the permission `<persona>:<resource>:<action>` and
// returns it.
func (p *PersonaDef) Permission(resource, action string) iam.Perm {
	perm := ident.Perm(p.Persona.String() + ":" + resource + ":" + action)
	switch {
	case !ident.ValidSegment(resource) || !ident.ValidSegment(action):
		p.model.errorf("persona %q permission %q:%q: each segment must match [a-z][a-z0-9-]*", p.Persona, resource, action)
		return iam.Perm{}
	case p.builtIn(perm):
		p.model.errorf("permission %q is built in", perm)
	case p.declared[perm]:
		p.model.errorf("permission %q declared twice", perm)
	default:
		p.declared[perm] = true
		p.spec.Permissions = append(p.spec.Permissions, perm)
	}
	return perm
}

// Declare declares permissions given whole, `<persona>:<resource>:<action>`,
// such as strings read from configuration, and returns them in order. A built-in among them is returned as it is; any other
// follows Permission's rules.
func (p *PersonaDef) Declare(perms ...string) []iam.Perm {
	out := make([]iam.Perm, 0, len(perms))
	for _, text := range perms {
		persona, rest, _ := strings.Cut(text, ":")
		resource, action, ok := strings.Cut(rest, ":")
		switch {
		case persona != p.Persona.String() || !ok:
			p.model.errorf("persona %q permission %q: want %s:<resource>:<action>", p.Persona, text, p.Persona)
			out = append(out, iam.Perm{})
		case p.builtIn(ident.Perm(text)):
			out = append(out, ident.Perm(text))
		default:
			out = append(out, p.Permission(resource, action))
		}
	}
	return out
}

// DeclareOne declares one permission given whole, `<persona>:<resource>:<action>`,
// and returns it. It follows Declare's rules.
func (p *PersonaDef) DeclareOne(perm string) iam.Perm {
	return p.Declare(perm)[0]
}

func (p *PersonaDef) builtIn(perm iam.Perm) bool {
	return slices.Contains(rbac.Builtins(p.Persona, true, true, true), perm)
}

// Resource is one resource of the persona, for the pattern over all its
// actions.
func (p *PersonaDef) Resource(name string) Resource {
	if !ident.ValidSegment(name) {
		p.model.errorf("persona %q resource %q: name must match [a-z][a-z0-9-]*", p.Persona, name)
	}
	return Resource{persona: p.Persona, name: name}
}

// All is `<persona>:*`: every permission of the persona.
func (p *PersonaDef) All() iam.Perm { return p.Persona.OwnerGrant() }

// Permissions is the persona's catalog: the permissions declared with
// Permission and the built-ins AuthKit registers, sorted.
func (p *PersonaDef) Permissions() []iam.Perm { return rbac.Catalog(p.spec) }

// Expand lists every catalog permission some grant covers, in catalog order,
// such as a role's grants (Client.RolePermissions) or an identity's
// (Client.EffectivePermissions): the owner's `<persona>:*` lists each
// permission. GET /me/permissions answers the same expansion. It reads no
// database.
func (p *PersonaDef) Expand(grants []iam.Perm) []iam.Perm {
	return rbac.Expand(p.Permissions(), grants)
}

// Role declares a role held in the persona's groups and returns it. Each grant
// is a permission or pattern (Resource.All, All), or a role of this persona
// whose permissions the new role includes. A persona role holds only its own
// persona's permissions; a root role may hold any persona's, and applies in
// every group of that persona. A name starting `custom-` is a custom role's,
// never a declared one's.
func (p *PersonaDef) Role(name string, grants ...iam.Grant) iam.Role {
	role := ident.Role(p.Persona, name)
	switch {
	case role.IsZero():
		p.model.errorf("persona %q role %q: name must match [a-z][a-z0-9-]*", p.Persona, name)
		return iam.Role{}
	case role == p.Owner:
		p.model.errorf("persona %q: the %q role is built in: use Owner", p.Persona, name)
		return role
	}
	def := rbac.RoleSpec{Name: role}
	for _, g := range grants {
		switch g := g.(type) {
		case iam.Perm:
			if g.IsZero() {
				p.model.errorf("persona %q role %q: a grant is the zero permission", p.Persona, name)
				continue
			}
			def.Grants = append(def.Grants, g)
		case iam.Role:
			if g.Persona() != p.Persona {
				p.model.errorf("persona %q role %q includes %q, a role of another persona", p.Persona, name, g)
				continue
			}
			def.Includes = append(def.Includes, g)
		}
	}
	p.model.roles = append(p.model.roles, def)
	return role
}

// RequireMFA marks permissions, or patterns over the persona's catalog, that
// need a second factor: a subject holding a grant that reaches one, through
// any role, include or root role, must enroll MFA before using authenticated
// access. Human assignments may precede enrollment; no API key or application
// may hold it. root:members:manage and root:users:manage always
// need MFA.
func (p *PersonaDef) RequireMFA(perms ...iam.Perm) {
	p.spec.RequireMFA = append(p.spec.RequireMFA, perms...)
}

// RootDef is root: a persona, plus the account administration and tenant
// directory permissions AuthKit registers on it.
type RootDef struct {
	*PersonaDef
	Users   UserPerms
	Tenants TenantPerms
}

// TenantDef is business-scoped account administration. Its owner also covers
// the non-root personas of groups belonging to that same tenant.
type TenantDef struct {
	*PersonaDef
	Users UserPerms
}

// Resource is one resource of a persona.
type Resource struct {
	persona iam.Persona
	name    string
}

// All is `<persona>:<resource>:*`: every action on the resource.
func (r Resource) All() iam.Perm {
	return ident.Perm(r.persona.String() + ":" + r.name + ":" + iam.PermWildcard)
}

// MemberPerms are a persona's built-in membership permissions.
type MemberPerms struct {
	Resource
	Read   iam.Perm // see who holds which role, and the role catalog
	Manage iam.Perm // give someone a role, change it or take it away; invites
}

// CredentialPerms are the credential permissions, registered with APIKeys,
// RemoteApplications or OAuthClients.
type CredentialPerms struct {
	Resource
	Read   iam.Perm // list the group's API keys and OAuth clients
	Manage iam.Perm // mint, revoke and re-role them; register and change clients
}

// RolePerms are the role permissions, registered with CustomRoles.
type RolePerms struct {
	Resource
	Read   iam.Perm // read what the group's roles grant
	Manage iam.Perm // create, change and delete the group's custom roles
}

// DirectoryPerms are the directory permissions, registered with
// RemoteApplications: the group's remote applications' users, provisioned
// over SCIM (docs/scim.md).
type DirectoryPerms struct {
	Resource
	Read   iam.Perm // read the directory
	Manage iam.Perm // provision it: create, replace, patch and delete users
}

// TenantPerms are root's tenant directory permissions.
type TenantPerms struct {
	Resource
	Read   iam.Perm // look tenants up by ID, name or former name
	Manage iam.Perm // create tenants and rename them
}

// UserPerms are root's account administration permissions.
type UserPerms struct {
	Resource
	Read   iam.Perm // look through accounts and their sign-in history
	Ban    iam.Perm // ban and unban
	Delete iam.Perm // delete an account, or restore it within its 30 days; release a reserved name
	Manage iam.Perm // edit someone else's account and sign them out everywhere
	Invite iam.Perm // invite someone to create an account
}

// compileRoles checks the declared model and compiles it, once, into the
// schema the engine authorizes against; nil is root-only.
func compileRoles(r *Roles) (*rbac.Schema, error) {
	if r == nil {
		return rbac.Default(), nil
	}
	if err := errors.Join(r.errs...); err != nil {
		return nil, fmt.Errorf("authkit: Config.Roles: %w", err)
	}
	personas := make([]rbac.PersonaSpec, 0, len(r.personas))
	for _, p := range r.personas {
		if !p.Persona.IsZero() {
			personas = append(personas, p.spec)
		}
	}
	s, err := rbac.New(personas, r.roles)
	if err != nil {
		return nil, fmt.Errorf("authkit: Config.Roles: %w", err)
	}
	return s, nil
}

// oauthClients reports whether a persona registers group OAuth clients.
func (r *Roles) oauthClients() bool {
	if r == nil {
		return false
	}
	for _, d := range r.personas {
		if d.spec.OAuthClients {
			return true
		}
	}
	return false
}

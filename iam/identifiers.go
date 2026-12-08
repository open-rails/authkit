package iam

import (
	"fmt"
	"strings"
)

// The app declares its personas, permissions and roles once, with
// authkit.NewRoles, and passes those values around; a string never converts
// to one, so a misspelled name is a compile error. A name read at run time
// (a request parameter, a config file) goes through the schema: Client.Persona,
// Client.Permission and Client.Role. The text forms (MarshalText) are for wire
// formats; decoding one checks only its syntax.

// Persona is a type of permission group (`channel`, `org`, `merchant`). A
// permission group is one instance of a persona. root is the persona with
// exactly one group, the whole site. The persona is the first segment of
// every permission its groups use.
type Persona struct{ name string }

// RootPersona is the persona with exactly one group, the whole site. It
// always exists.
func RootPersona() Persona { return Persona{"root"} }

// TenantPersona is the built-in business account and administration scope.
func TenantPersona() Persona { return Persona{"tenant"} }

// String is the persona's name, "" for the zero Persona.
func (p Persona) String() string { return p.name }

func (p Persona) IsZero() bool { return p.name == "" }

// OwnerRole is the role every persona has: it holds the whole namespace,
// OwnerGrant. The root owner also holds every other persona's OwnerGrant.
func (p Persona) OwnerRole() Role { return Role{persona: p, name: ownerRoleName} }

// OwnerGrant is the owner's grant `<persona>:*`.
func (p Persona) OwnerGrant() Perm { return Perm{p.name + ":" + PermWildcard} }

func (p Persona) MarshalText() ([]byte, error) { return []byte(p.name), nil }

// ParsePersona parses a non-empty persona name ([a-z][a-z0-9-]*). It checks
// syntax only; use Client.Persona to look up a registered persona.
func ParsePersona(s string) (Persona, error) {
	if !validSegment(s) {
		return Persona{}, fmt.Errorf("iam: persona %q must match [a-z][a-z0-9-]*", s)
	}
	return Persona{s}, nil
}

// UnmarshalText reads a persona name; empty is the zero Persona.
func (p *Persona) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*p = Persona{}
		return nil
	}
	parsed, err := ParsePersona(string(b))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

const ownerRoleName = "owner"

// Role is a role of a persona: its owner role or one the app declares
// (`moderator`). A role bundles permissions; where
// it is held is its scope, and a role held on root applies in every group. Its
// text form is `<persona>:<name>` (`channel:moderator`).
type Role struct {
	persona Persona
	name    string
}

// Persona is the persona whose groups the role is held in.
func (r Role) Persona() Persona { return r.persona }

// Name is the role's name within its persona (`moderator`).
func (r Role) Name() string { return r.name }

func (r Role) IsZero() bool { return r == Role{} }

// IsOwner reports whether r is its persona's owner role.
func (r Role) IsOwner() bool { return !r.persona.IsZero() && r.name == ownerRoleName }

// String is `<persona>:<name>`, "" for the zero Role.
func (r Role) String() string {
	if r.IsZero() {
		return ""
	}
	return r.persona.name + ":" + r.name
}

func (r Role) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// ParseRole parses a non-empty `<persona>:<name>` role identifier. It checks
// syntax only; use Client.Role to look up a registered role.
func ParseRole(s string) (Role, error) {
	persona, name, ok := strings.Cut(s, ":")
	if !ok || !validSegment(persona) || !validSegment(name) {
		return Role{}, fmt.Errorf("iam: role %q must be <persona>:<name>, each [a-z][a-z0-9-]*", s)
	}
	return Role{persona: Persona{persona}, name: name}, nil
}

// UnmarshalText reads `<persona>:<name>`; empty is the zero Role.
func (r *Role) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*r = Role{}
		return nil
	}
	parsed, err := ParseRole(string(b))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// Perm is a permission `<persona>:<resource>:<action>` (`channel:posts:edit`)
// or a grant pattern, where `*` replaces the action (`channel:posts:*`) or
// everything after the persona (`channel:*`, the owner).
type Perm struct{ s string }

// String is the permission's text, "" for the zero Perm.
func (p Perm) String() string { return p.s }

func (p Perm) IsZero() bool { return p.s == "" }

func (p Perm) MarshalText() ([]byte, error) { return []byte(p.s), nil }

// ParsePerm parses a non-empty permission or pattern (`<persona>:<resource>:<action>`
// or a wildcard pattern over it). It checks syntax only; use Client.Permission
// to look up a registered permission.
func ParsePerm(s string) (Perm, error) {
	if !validPermText(s) {
		return Perm{}, fmt.Errorf("iam: permission %q must be <persona>:<resource>:<action> or a pattern over it", s)
	}
	return Perm{s}, nil
}

// UnmarshalText reads a permission or pattern: a persona, then one or more
// segments, each a name or `*` (catalogs use `<persona>:<resource>:<action>`;
// tokens from other platforms may not). Empty is the zero Perm.
func (p *Perm) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*p = Perm{}
		return nil
	}
	parsed, err := ParsePerm(string(b))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

func validPermText(s string) bool {
	_, ok := permSegments(s)
	return ok
}

// permSegments splits well-formed permission text: a persona name, then one
// or more segments, each a name or `*`.
func permSegments(s string) ([]string, bool) {
	segs := strings.Split(s, ":")
	if len(segs) < 2 || !validSegment(segs[0]) {
		return nil, false
	}
	for _, seg := range segs[1:] {
		if seg != PermWildcard && !validSegment(seg) {
			return nil, false
		}
	}
	return segs, true
}

// Grant is what a role holds: a permission or pattern, or another role of the
// same persona whose permissions it includes. Only Perm and Role are Grants.
type Grant interface{ grant() }

func (Perm) grant() {}
func (Role) grant() {}

// Perms converts permissions into a []Grant slice so callers can pass a
// permission list directly to PersonaDef.Role(name, iam.Perms(list...)...).
func Perms(perms ...Perm) []Grant {
	out := make([]Grant, len(perms))
	for i, p := range perms {
		out[i] = p
	}
	return out
}

// SubjectKind discriminates who holds a role in a permission group.
type SubjectKind string

const (
	SubjectKindUser              SubjectKind = "user"
	SubjectKindRemoteApplication SubjectKind = "remote_application"
)

// Subject is an account that can hold roles in a permission group: a user or
// a remote application.
type Subject struct {
	ID   string      `json:"id"`
	Kind SubjectKind `json:"kind"`
}

func UserSubject(id string) Subject { return Subject{ID: id, Kind: SubjectKindUser} }
func RemoteApplicationSubject(id string) Subject {
	return Subject{ID: id, Kind: SubjectKindRemoteApplication}
}

// PermWildcard is the wildcard CHARACTER used inside namespace-anchored globs
// (`org:*`, `org:members:*`, `org:*:read`, `root:*`). A bare standalone `*`
// is NOT a valid grant — it is rejected everywhere.
const PermWildcard = "*"

// Persona returns the permission's first segment: its namespace.
func (p Perm) Persona() Persona {
	s, _, _ := strings.Cut(p.s, ":")
	return Persona{s}
}

// Covers reports whether grant g authorizes required permission p (e.g.
// `org:*` covers `org:posts:edit`, while `org:posts:edit` does not cover
// `org:*`). A grant is a literal (`org:members:read`) or a pattern whose
// segments after the persona may be `*`: `org:*` covers every `org:`
// permission; any other pattern covers only permissions with as many
// segments (`org:members:*` covers `org:members:read`, not
// `org:members:read:x`). The persona is always literal, so a bare `*` covers
// nothing. When p is itself a pattern, Covers reports whether g covers all
// of it. Malformed text on either side covers nothing, and nothing is
// trimmed. testdata/perm_vectors.json pins this rule.
func (g Perm) Covers(p Perm) bool {
	gs, ok := permSegments(g.s)
	if !ok {
		return false
	}
	ps, ok := permSegments(p.s)
	if !ok || gs[0] != ps[0] {
		return false
	}
	if len(gs) == 2 && gs[1] == PermWildcard {
		return true
	}
	if len(gs) != len(ps) {
		return false
	}
	for i := 1; i < len(gs); i++ {
		if gs[i] != PermWildcard && gs[i] != ps[i] {
			return false
		}
	}
	return true
}

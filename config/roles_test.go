package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/open-rails/authkit/config"
	"github.com/open-rails/authkit/iam"
	internalconfig "github.com/open-rails/authkit/internal/config"
)

func TestPersonaDefDeclareOne(t *testing.T) {
	roles := config.NewRoles()
	channel := roles.Persona("channel")

	readPosts := channel.DeclareOne("channel:posts:read")
	if readPosts.String() != "channel:posts:read" {
		t.Fatalf("DeclareOne custom perm = %q, want %q", readPosts, "channel:posts:read")
	}

	membersRead := channel.DeclareOne("channel:members:read")
	if membersRead != channel.Members.Read {
		t.Fatalf("DeclareOne built-in perm = %q, want %q", membersRead, channel.Members.Read)
	}

	if !slices.Contains(channel.Permissions(), readPosts) {
		t.Fatalf("catalog %v missing %q", channel.Permissions(), readPosts)
	}

	if _, err := internalconfig.CompileRoles(roles); err != nil {
		t.Fatalf("CompileRoles unexpected error: %v", err)
	}
}

func TestPersonaDefDeclareOneErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		perm string
		want string
	}{
		{name: "wrong persona", perm: "other:posts:read", want: "want channel:<resource>:<action>"},
		{name: "missing action", perm: "channel:posts", want: "want channel:<resource>:<action>"},
		{name: "invalid segment", perm: "channel:Posts:read", want: "must match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roles := config.NewRoles()
			channel := roles.Persona("channel")
			if got := channel.DeclareOne(tc.perm); got != (iam.Perm{}) {
				t.Fatalf("DeclareOne(%q) = %q, want zero Perm", tc.perm, got)
			}
			_, err := internalconfig.CompileRoles(roles)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CompileRoles = %v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("duplicate", func(t *testing.T) {
		roles := config.NewRoles()
		channel := roles.Persona("channel")
		_ = channel.DeclareOne("channel:posts:read")
		_ = channel.DeclareOne("channel:posts:read")
		_, err := internalconfig.CompileRoles(roles)
		if err == nil || !strings.Contains(err.Error(), "declared twice") {
			t.Fatalf("CompileRoles = %v, want duplicate error", err)
		}
	})
}

func TestNewRolesOptionsApplyToRootAndTenant(t *testing.T) {
	roles := config.NewRoles(config.APIKeys, config.CustomRoles)
	schema, err := internalconfig.CompileRoles(roles)
	if err != nil {
		t.Fatalf("CompileRoles: %v", err)
	}
	for _, persona := range []iam.Persona{iam.RootPersona(), iam.TenantPersona()} {
		p, ok := schema.Persona(persona)
		if !ok {
			t.Fatalf("schema missing persona %q", persona)
		}
		if !p.APIKeys || !p.CustomRoles {
			t.Fatalf("persona %q: APIKeys=%v CustomRoles=%v, want both true", persona, p.APIKeys, p.CustomRoles)
		}
		if p.OAuthClients || p.RemoteApplications {
			t.Fatalf("persona %q: OAuthClients=%v RemoteApplications=%v, want both false", persona, p.OAuthClients, p.RemoteApplications)
		}
	}
}

package authkitgin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/open-rails/authkit"
	authkitgin "github.com/open-rails/authkit/adapters/gin"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

var (
	_ verify.Authority             = (*authkit.Client)(nil)
	_ verify.Authority             = (*authkit.TenantClient)(nil)
	_ verify.TenantActorResolver   = (*authkit.Client)(nil)
	_ verify.TenantActorResolver   = (*authkit.TenantClient)(nil)
	_ verify.TenantMemberAuthority = (*authkit.Client)(nil)
	_ verify.TenantMemberAuthority = (*authkit.TenantClient)(nil)
)

type stubAuthority struct {
	known map[iam.Perm]bool
	cl    verify.Claims
	allow map[iam.Perm]bool
}

func (s *stubAuthority) VerifyRequest(*http.Request) (verify.Claims, error) { return s.cl, nil }
func (s *stubAuthority) Can(_ context.Context, _ auth.Identity, _ iam.GroupRef, perm iam.Perm) (bool, error) {
	return s.allow[perm], nil
}
func (s *stubAuthority) KnownPermission(perm iam.Perm) bool                  { return s.known[perm] }
func (s *stubAuthority) CheckSession(context.Context, verify.Claims) error   { return nil }
func (s *stubAuthority) CheckRecentSignIn(context.Context, verify.Claims) error { return nil }

type stubVerified struct{ id auth.Identity }

func (v stubVerified) Identity() auth.Identity { return v.id }

type stubAuthFn func(*http.Request) (auth.Verified, error)

func (f stubAuthFn) Authenticate(r *http.Request) (auth.Verified, error) { return f(r) }

type stubTenantAuth struct {
	actor iam.TenantActor
	err   error
}

func (s *stubTenantAuth) Authenticator() auth.Authenticator {
	return stubAuthFn(func(*http.Request) (auth.Verified, error) {
		return stubVerified{id: auth.Identity{Subject: s.actor.AccountID}}, nil
	})
}

func (s *stubTenantAuth) ResolveTenantActor(context.Context, auth.Verified) (iam.TenantActor, error) {
	return s.actor, s.err
}

func TestGinRequireAnyPermissionAndTenantMember(t *testing.T) {
	gin.SetMode(gin.TestMode)

	pAdmin, err := iam.ParsePerm("root:users:read")
	if err != nil {
		t.Fatal(err)
	}
	pRead, err := iam.ParsePerm("shop:orders:read")
	if err != nil {
		t.Fatal(err)
	}
	tenantID := iam.NewTenantID()
	otherTenant := iam.NewTenantID()

	a := &stubAuthority{
		known: map[iam.Perm]bool{pAdmin: true, pRead: true},
		cl: verify.Claims{
			Kind:      verify.TokenUser,
			Issuer:    "https://auth.example",
			UserID:    "user-1",
			SessionID: "sess-1",
		},
		allow: map[iam.Perm]bool{pRead: true},
	}

	r := gin.New()
	r.GET("/any-allow",
		authkitgin.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
			verify.PermissionRequirement{Group: iam.GroupByID("g-1"), Permission: pRead},
		),
		func(c *gin.Context) { c.Status(http.StatusNoContent) },
	)
	r.GET("/any-deny",
		authkitgin.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
		),
		func(c *gin.Context) { t.Error("handler should not run on deny") },
	)

	ta := &stubTenantAuth{actor: iam.TenantActor{AccountID: "user-1", TenantID: tenantID}}
	r.GET("/tenant-ok",
		authkitgin.RequireTenantMember(ta, tenantID),
		func(c *gin.Context) {
			actor, ok := verify.TenantActorFromContext(c.Request.Context())
			if !ok || actor.AccountID != "user-1" || actor.TenantID != tenantID {
				t.Errorf("TenantActorFromContext = (%+v, %v)", actor, ok)
			}
			c.Status(http.StatusOK)
		},
	)
	r.GET("/tenant-mismatch",
		authkitgin.RequireTenantMember(ta, otherTenant),
		func(c *gin.Context) { t.Error("handler should not run on tenant mismatch") },
	)

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/any-allow", http.StatusNoContent},
		{"/any-deny", http.StatusForbidden},
		{"/tenant-ok", http.StatusOK},
		{"/tenant-mismatch", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("GET %s = %d, want %d: %s", tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Verify iam.Perms integrates directly with PersonaDef.Role.
	roles := authkit.NewRoles()
	shop := roles.Persona("shop")
	perms := []iam.Perm{shop.Permission("orders", "read"), shop.Permission("orders", "write")}
	role := shop.Role("operator", iam.Perms(perms...)...)
	if role.String() != "shop:operator" {
		t.Fatalf("Role with iam.Perms = %q, want shop:operator", role)
	}
}

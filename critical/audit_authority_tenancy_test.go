package critical_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
)

// TestAuditAuthorityRequireAccount covers S-C1: a tenant owner checking
// account authority must compare its own root authority (empty) against the
// target's root grants rather than reusing its canonical tenant-group grants.
func TestAuditAuthorityRequireAccount(t *testing.T) {
	t.Parallel()
	var rootShopReader iam.Role
	f := newFixture(t, multiTenant, authtest.WithConfig(func(c *authkit.Config) {
		store := c.Roles.Persona("store")
		rootShopReader = c.Roles.Root.Role("storereader", store.Permission("orders", "read"), c.Roles.Tenant.Users.Read)
	}))
	ctx := t.Context()

	tenantOwner := f.user(t)
	_, err := f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(f.tenant.String()), iam.UserSubject(tenantOwner.ID), iam.TenantPersona().OwnerRole())
	noError(t, err)
	ownerWho := f.identity(t, f.signIn(t, tenantOwner).AccessToken)

	// Victim 1 holds a root role whose permission (shop:orders:read) is also
	// covered by tenant:owner on the tenant group. Previously, requireAccount
	// overwrote auth with tenantAuth and skipped reloading rootAuth, letting
	// the tenant owner take over this global operator's account.
	globalShopOp := f.user(t)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(globalShopOp.ID), rootShopReader)
	noError(t, err)

	// Victim 2 holds a root:users:read auditor role on root.
	globalAuditor := f.user(t)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(globalAuditor.ID), f.rootReader)
	noError(t, err)

	for _, victim := range []struct {
		name string
		user authtest.User
	}{
		{"root_shop_operator", globalShopOp},
		{"root_auditor", globalAuditor},
	} {
		t.Run(victim.name, func(t *testing.T) {
			if err := f.auth.Users().Ban(ctx, ownerWho, victim.user.ID, iam.Ban{Reason: "escalation"}); !errors.Is(err, iam.ErrAccountAuthorityEscalation) {
				t.Fatalf("tenant owner banned %s: %v, want ErrAccountAuthorityEscalation", victim.name, err)
			}
			results, err := f.auth.Users().Delete(ctx, ownerWho, []string{victim.user.ID})
			noError(t, err)
			if len(results) != 1 || !errors.Is(results[0].Err, iam.ErrAccountAuthorityEscalation) {
				t.Fatalf("tenant owner deleted %s: %+v, want ErrAccountAuthorityEscalation", victim.name, results)
			}
			newName := "hijacked" + strings.ReplaceAll(victim.name, "_", "")
			if _, err := f.auth.Users().Update(ctx, ownerWho, victim.user.ID, iam.UserUpdate{Username: &newName}); !errors.Is(err, iam.ErrAccountAuthorityEscalation) {
				t.Fatalf("tenant owner updated %s: %v, want ErrAccountAuthorityEscalation", victim.name, err)
			}
			if _, err := f.auth.Sessions().RevokeAll(ctx, ownerWho, victim.user.ID); !errors.Is(err, iam.ErrAccountAuthorityEscalation) {
				t.Fatalf("tenant owner revoked sessions of %s: %v, want ErrAccountAuthorityEscalation", victim.name, err)
			}
		})
	}

	// Sanity check: the same tenant owner CAN manage an ordinary user in its tenant.
	ordinary := f.user(t)
	noError(t, f.auth.Users().Ban(ctx, ownerWho, ordinary.ID, iam.Ban{Reason: "policy"}))
	noError(t, f.auth.Users().Unban(ctx, ownerWho, ordinary.ID))
}

// TestAuditCrossTenantGroupIsolation covers S-H5: a ForTenant view cannot read
// or mutate another tenant's groups across all group-scoped native methods, and
// HTTP GroupHandler fails closed when a request targets a group outside the
// selected tenant.
func TestAuditCrossTenantGroupIsolation(t *testing.T) {
	t.Parallel()
	var oauthShop *authkit.PersonaDef
	var oauthShopReader iam.Role
	f := newFixture(t, multiTenant, authtest.WithConfig(func(c *authkit.Config) {
		oauthShop = c.Roles.Persona("merchant", authkit.APIKeys, authkit.CustomRoles, authkit.RemoteApplications, authkit.OAuthClients)
		oauthShopReader = oauthShop.Role("reader", oauthShop.Permission("items", "read"))
	}))
	ctx := t.Context()

	tenantA, tenantB := iam.NewTenantID(), iam.NewTenantID()
	noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: tenantA, Slug: "iso-a"}))
	noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: tenantB, Slug: "iso-b"}))
	viewA, err := f.auth.ForTenant(ctx, tenantA)
	noError(t, err)
	viewB, err := f.auth.ForTenant(ctx, tenantB)
	noError(t, err)

	userA, err := viewA.Users().Create(ctx, iam.NewUser{Email: "user-a@example.com", Username: "userisoa", Password: authtest.Password, EmailVerified: true})
	noError(t, err)
	userB, err := viewB.Users().Create(ctx, iam.NewUser{Email: "user-b@example.com", Username: "userisob", Password: authtest.Password, EmailVerified: true})
	noError(t, err)
	subA, subB := iam.UserSubject(userA.ID), iam.UserSubject(userB.ID)

	groupA, err := viewA.Groups().Create(ctx, iam.NewGroup{Persona: oauthShop.Persona, Owner: &subA})
	noError(t, err)
	groupB, err := viewB.Groups().Create(ctx, iam.NewGroup{Persona: oauthShop.Persona, Owner: &subB})
	noError(t, err)
	refA, refB := iam.GroupByID(groupA.ID), iam.GroupByID(groupB.ID)

	// Populate groupB with API key, custom role, OAuth client, remote app, invitation.
	sys := iam.SystemIdentity()
	keyB, err := viewB.APIKeys().Create(ctx, sys, refB, iam.NewAPIKey{Name: "b-key", Role: oauthShopReader})
	noError(t, err)
	customRoleB, err := viewB.Groups().CreateRole(ctx, sys, refB, iam.NewGroupRole{Name: "helper", Permissions: []iam.Perm{oauthShop.Permission("items", "read")}})
	noError(t, err)
	oauthB, err := viewB.OAuth().CreateClient(ctx, sys, refB, iam.NewOAuthClient{
		ClientName:              "B App",
		RedirectURIs:            []string{"https://b.example/callback"},
		TokenEndpointAuthMethod: iam.OAuthClientSecretBasic,
		Scope:                   "openid",
	})
	noError(t, err)
	appB, err := viewB.RemoteApps().Upsert(ctx, sys, refB, iam.RemoteApplication{
		Issuer:  "https://remote-b.example",
		JWKSURI: "https://remote-b.example/.well-known/jwks.json",
		Enabled: true,
	})
	noError(t, err)
	invB, err := viewB.Invitations().Create(ctx, sys, refB, iam.NewInvitation{Role: oauthShopReader})
	noError(t, err)

	// Also test a soft-deleted groupB2's remote app via viewA.RemoteApps().Get.
	groupB2, err := viewB.Groups().Create(ctx, iam.NewGroup{Persona: oauthShop.Persona})
	noError(t, err)
	appBDeleted, err := viewB.RemoteApps().Upsert(ctx, sys, iam.GroupByID(groupB2.ID), iam.RemoteApplication{
		Issuer:  "https://remote-b-deleted.example",
		JWKSURI: "https://remote-b-deleted.example/.well-known/jwks.json",
		Enabled: true,
	})
	noError(t, err)
	noError(t, viewB.Groups().Delete(ctx, iam.GroupByID(groupB2.ID)))

	// Every group-scoped read & mutation via viewA targeting groupB must fail closed.
	t.Run("native_for_tenant_blocks_cross_tenant_groups", func(t *testing.T) {
		if _, err := viewA.Groups().SetRole(ctx, sys, refB, subA, oauthShopReader); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("SetGroupRole cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.Groups().RemoveMember(ctx, sys, refB, subB); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RemoveGroupMember cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.Groups().CreateRole(ctx, sys, refB, iam.NewGroupRole{Name: "intruder", Permissions: []iam.Perm{oauthShop.Permission("items", "read")}}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("CreateGroupRole cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.Groups().UpdateRole(ctx, sys, refB, customRoleB.Name, iam.GroupRoleUpdate{Permissions: []iam.Perm{oauthShop.Permission("items", "read")}}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("UpdateGroupRole cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.Groups().DeleteRole(ctx, sys, refB, customRoleB.Name); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("DeleteGroupRole cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.APIKeys().Create(ctx, sys, refB, iam.NewAPIKey{Name: "stolen", Role: oauthShopReader}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("CreateAPIKey cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.APIKeys().List(ctx, refB, iam.PageRequest{}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("ListAPIKeys cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.APIKeys().Revoke(ctx, sys, refB, keyB.APIKey.ID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RevokeAPIKey cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.OAuth().CreateClient(ctx, sys, refB, iam.NewOAuthClient{
			ClientName: "Cross", RedirectURIs: []string{"https://evil.example/cb"}, TokenEndpointAuthMethod: iam.OAuthClientNone, Scope: "openid",
		}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("CreateGroupOAuthClient cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.OAuth().ListClients(ctx, refB); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("GroupOAuthClients cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.OAuth().GetClient(ctx, refB, oauthB.ClientID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("GroupOAuthClient cross-tenant = %v, want ErrGroupNotFound", err)
		}
		disabled := true
		if _, err := viewA.OAuth().UpdateClient(ctx, sys, refB, oauthB.ClientID, iam.OAuthClientUpdate{Disabled: &disabled}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("UpdateGroupOAuthClient cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.OAuth().RotateClientSecret(ctx, sys, refB, oauthB.ClientID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RotateGroupOAuthClientSecret cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.OAuth().DeleteClient(ctx, sys, refB, oauthB.ClientID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("DeleteGroupOAuthClient cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.RemoteApps().Upsert(ctx, sys, refB, iam.RemoteApplication{
			Issuer: "https://evil-b.example", JWKSURI: "https://evil-b.example/jwks.json", Enabled: true,
		}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("UpsertRemoteApplication cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.RemoteApps().Delete(ctx, sys, refB, appB.ID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("DeleteRemoteApplication cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.RemoteApps().List(ctx, refB, iam.PageRequest{}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("ListRemoteApplications cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.RemoteApps().Declare(ctx, refB, nil); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("DeclareRemoteApplications cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.RemoteApps().Get(ctx, iam.AppByID(appB.ID)); !errors.Is(err, iam.ErrRemoteApplicationNotFound) {
			t.Fatalf("RemoteApplication(by ID) cross-tenant = %v, want ErrRemoteApplicationNotFound", err)
		}
		if _, err := viewA.RemoteApps().Get(ctx, iam.AppByIssuer(appB.Issuer)); !errors.Is(err, iam.ErrRemoteApplicationNotFound) {
			t.Fatalf("RemoteApplication(by Issuer) cross-tenant = %v, want ErrRemoteApplicationNotFound", err)
		}
		if _, err := viewA.RemoteApps().Get(ctx, iam.AppByID(appBDeleted.ID)); !errors.Is(err, iam.ErrRemoteApplicationNotFound) {
			t.Fatalf("RemoteApplication(deleted group) cross-tenant = %v, want ErrRemoteApplicationNotFound", err)
		}
		if _, err := viewA.RemoteApps().UserRoles(ctx, refB); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RemoteUserRoles cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.RemoteApps().RemoveUserRole(ctx, sys, refB, iam.NewTenantID().String()); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RemoveRemoteUserRole cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.Invitations().Create(ctx, sys, refB, iam.NewInvitation{Role: oauthShopReader}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("CreateInvitation cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if _, err := viewA.Invitations().List(ctx, refB, iam.PageRequest{}); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("ListInvitations cross-tenant = %v, want ErrGroupNotFound", err)
		}
		if err := viewA.Invitations().Revoke(ctx, sys, refB, invB.Invitation.ID); !errors.Is(err, iam.ErrGroupNotFound) {
			t.Fatalf("RevokeInvitation cross-tenant = %v, want ErrGroupNotFound", err)
		}

		// Sanity: own tenant groupA and root remain accessible through viewA,
		// and viewB still sees its untouched resources.
		if _, err := viewA.APIKeys().List(ctx, refA, iam.PageRequest{}); err != nil {
			t.Fatalf("ListAPIKeys own group = %v", err)
		}
		if _, err := viewA.Invitations().List(ctx, iam.RootGroup(), iam.PageRequest{}); err != nil {
			t.Fatalf("ListInvitations root via viewA = %v", err)
		}
		if got, err := viewB.RemoteApps().Get(ctx, iam.AppByID(appB.ID)); err != nil || got.ID != appB.ID {
			t.Fatalf("viewB lost its own app: %+v, %v", got, err)
		}
		if got, err := viewB.RemoteApps().Get(ctx, iam.AppByID(appBDeleted.ID)); err != nil || got.ID != appBDeleted.ID {
			t.Fatalf("viewB lost its deleted-group app: %+v, %v", got, err)
		}
	})

	t.Run("http_group_handler_blocks_cross_tenant_group_even_for_root_owner", func(t *testing.T) {
		rootA, err := viewA.Users().Create(ctx, iam.NewUser{Email: "root-a@example.com", Username: "rootisoa", Password: authtest.Password, EmailVerified: true})
		noError(t, err)
		_, err = f.auth.Groups().SetRole(ctx, sys, iam.RootGroup(), iam.UserSubject(rootA.ID), iam.RootPersona().OwnerRole())
		noError(t, err)

		srvA := httptest.NewServer(viewA.Handler())
		t.Cleanup(srvA.Close)
		fixA := &fixture{auth: f.auth, server: srvA, t: t, dpop: newFixtureKey(t), cfg: f.cfg}
		tokA := fixA.signIn(t, authtest.User{ID: rootA.ID, Email: "root-a@example.com", Password: authtest.Password}).AccessToken

		// On Tenant A's HTTP surface, groupB is forbidden even to a root owner.
		fixA.call(t, "GET", "/groups/"+groupB.ID+"/members", tokA, nil).expect(t, http.StatusForbidden, "forbidden")
		fixA.call(t, "PUT", "/groups/"+groupB.ID+"/members/users/"+userA.ID, tokA, map[string]string{"role": oauthShopReader.String()}).expect(t, http.StatusForbidden, "forbidden")
		fixA.call(t, "GET", "/groups/"+groupB.ID+"/api-keys", tokA, nil).expect(t, http.StatusForbidden, "forbidden")
		fixA.call(t, "POST", "/groups/"+groupB.ID+"/api-keys", tokA, map[string]string{"name": "cross", "role": oauthShopReader.String()}).expect(t, http.StatusForbidden, "forbidden")
		fixA.call(t, "GET", "/groups/"+groupB.ID+"/invitations", tokA, nil).expect(t, http.StatusForbidden, "forbidden")
		fixA.call(t, "GET", "/groups/"+tenantB.String()+"/members", tokA, nil).expect(t, http.StatusForbidden, "forbidden")

		// Own tenant groupA and root remain accessible.
		fixA.call(t, "GET", "/groups/"+groupA.ID+"/members", tokA, nil).want(t, http.StatusOK, "")
		fixA.call(t, "GET", "/groups/root/members", tokA, nil).want(t, http.StatusOK, "")
	})
}

// TestAuditTenantGroupStepUp covers S-M2: mutating the canonical tenant admin
// group over HTTP requires a recent interactive sign-in (step-up), just like
// the root group.
func TestAuditTenantGroupStepUp(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()

	owner := f.user(t)
	mate := f.user(t)
	tenantRef := iam.GroupByID(f.tenant.String())
	_, err := f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), tenantRef, iam.UserSubject(owner.ID), iam.TenantPersona().OwnerRole())
	noError(t, err)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), tenantRef, iam.UserSubject(mate.ID), f.tenantReader)
	noError(t, err)

	fresh := f.signIn(t, owner).AccessToken
	stale := authtest.StaleSession(t, f.auth, fresh)

	// Reads still succeed with a stale session.
	f.call(t, "GET", "/groups/"+f.tenant.String()+"/members", stale, nil).want(t, http.StatusOK, "")

	// Mutations on the tenant admin group require step-up when stale.
	memberPath := "/groups/" + f.tenant.String() + "/members/users/" + mate.ID
	f.call(t, "PUT", memberPath, stale, map[string]string{"role": iam.TenantPersona().OwnerRole().String()}).expect(t, http.StatusUnauthorized, "step_up_required")
	f.call(t, "DELETE", memberPath, stale, nil).expect(t, http.StatusUnauthorized, "step_up_required")
	f.call(t, "POST", "/groups/"+f.tenant.String()+"/invitations", stale, map[string]string{"role": f.tenantReader.String()}).expect(t, http.StatusUnauthorized, "step_up_required")
	f.call(t, "POST", "/groups/"+f.tenant.String()+"/invitations", stale, map[string]string{"email": "tenant-invitee@example.com"}).expect(t, http.StatusUnauthorized, "step_up_required")

	// With a fresh sign-in, mutations succeed, and revoking an invitation with
	// a stale session is also refused.
	r := f.call(t, "POST", "/groups/"+f.tenant.String()+"/invitations", fresh, map[string]string{"role": f.tenantReader.String()})
	r.want(t, http.StatusCreated, "")
	var created iam.InvitationCreated
	decode(t, r.body, &created)

	f.call(t, "DELETE", "/groups/"+f.tenant.String()+"/invitations/"+created.Invitation.ID, stale, nil).expect(t, http.StatusUnauthorized, "step_up_required")
	f.call(t, "DELETE", "/groups/"+f.tenant.String()+"/invitations/"+created.Invitation.ID, fresh, nil).want(t, http.StatusNoContent, "")
	f.call(t, "PUT", memberPath, fresh, map[string]string{"role": iam.TenantPersona().OwnerRole().String()}).want(t, http.StatusOK, "")
}

// TestAuditMePermissionsOracle covers S-M10: GET /me/permissions must not leak
// group existence, canonical UUID, or persona for cross-tenant groups or for
// non-root groups where the caller holds zero permissions and zero role.
func TestAuditMePermissionsOracle(t *testing.T) {
	t.Parallel()
	f := newFixture(t, multiTenant)
	ctx := t.Context()

	otherID := iam.NewTenantID()
	noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: otherID, Slug: "oracle-other"}))
	other, err := f.auth.ForTenant(ctx, otherID)
	noError(t, err)

	groupA, err := f.auth.Groups().Create(ctx, iam.NewGroup{Persona: f.shop.Persona})
	noError(t, err)
	groupB, err := other.Groups().Create(ctx, iam.NewGroup{Persona: f.shop.Persona})
	noError(t, err)

	stranger := f.user(t)
	strangerTok := f.signIn(t, stranger).AccessToken
	member := f.user(t)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(groupA.ID), iam.UserSubject(member.ID), f.reader)
	noError(t, err)
	memberTok := f.signIn(t, member).AccessToken
	_, rootTok := f.rootOwner(t)

	type permReply struct {
		GroupID     string   `json:"group_id"`
		Persona     string   `json:"persona"`
		Role        *string  `json:"role"`
		Permissions []string `json:"permissions"`
	}
	query := func(tok, gid string) permReply {
		t.Helper()
		path := "/me/permissions"
		if gid != "" {
			path += "?group_id=" + gid
		}
		r := f.call(t, "GET", path, tok, nil)
		r.want(t, http.StatusOK, "")
		var out permReply
		decode(t, r.body, &out)
		return out
	}

	unknownID := strings.ToUpper(iam.NewTenantID().String())
	unknown := query(strangerTok, unknownID)
	if unknown.GroupID != unknownID || unknown.Persona != "" || unknown.Role != nil || len(unknown.Permissions) != 0 {
		t.Fatalf("unexpected unknown baseline: %+v", unknown)
	}

	// Cross-tenant group (upper-cased UUID to check canonicalization oracle too).
	upperB := strings.ToUpper(groupB.ID)
	crossStranger := query(strangerTok, upperB)
	if crossStranger.GroupID != upperB || crossStranger.Persona != "" || crossStranger.Role != nil || len(crossStranger.Permissions) != 0 {
		t.Fatalf("cross-tenant group leaked to stranger: %+v", crossStranger)
	}
	// Even a root owner hitting Tenant A's endpoint cannot probe Tenant B's group.
	crossRoot := query(rootTok.AccessToken, upperB)
	if crossRoot.GroupID != upperB || crossRoot.Persona != "" || crossRoot.Role != nil || len(crossRoot.Permissions) != 0 {
		t.Fatalf("cross-tenant group leaked to root owner on tenant A: %+v", crossRoot)
	}
	// Same-tenant non-root group where caller holds zero permissions/role.
	upperA := strings.ToUpper(groupA.ID)
	sameNoPerm := query(strangerTok, upperA)
	if sameNoPerm.GroupID != upperA || sameNoPerm.Persona != "" || sameNoPerm.Role != nil || len(sameNoPerm.Permissions) != 0 {
		t.Fatalf("same-tenant group without permissions leaked persona/id: %+v", sameNoPerm)
	}

	// Legitimate callers still receive canonical GroupID, Persona, Role and Permissions.
	legit := query(memberTok, upperA)
	if legit.GroupID != groupA.ID || legit.Persona != "shop" || legit.Role == nil || *legit.Role != f.reader.String() || !slices.Contains(legit.Permissions, f.read.String()) {
		t.Fatalf("legitimate member got wrong /me/permissions: %+v", legit)
	}
	// Root group still returns canonical root id and persona="root".
	rootResp := query(strangerTok, "")
	if rootResp.GroupID == "" || rootResp.Persona != "root" || rootResp.Role != nil || len(rootResp.Permissions) != 0 {
		t.Fatalf("root /me/permissions changed unexpectedly: %+v", rootResp)
	}
}

// TestAuditSelfDeletionCheckFailClosed covers E-H6: when UserByID fails with a
// DB/context error inside checkSelfDeletion, self-deletion fails closed with an
// internal deletion_check error rather than bypassing Deps.DeletionCheck.
func TestAuditSelfDeletionCheckFailClosed(t *testing.T) {
	t.Parallel()
	var checked bool
	f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
		d.DeletionCheck = func(context.Context, string) error {
			checked = true
			return iam.ErrDeletionRefused
		}
	}))
	u := f.user(t)
	who := f.identity(t, f.signIn(t, u).AccessToken)

	// Cancelled context causes UserByID inside checkSelfDeletion to fail.
	// With the fix, checkSelfDeletion returns errmodel.Internal("deletion_check", err)
	// (an iam.Error with code "internal_error") instead of returning nil and
	// falling through to withAccountMutation (which returns raw context.Canceled).
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	results, err := f.auth.Users().Delete(cancelled, who, []string{u.ID})
	noError(t, err)
	if len(results) != 1 || results[0].Err == nil {
		t.Fatalf("expected failure on cancelled self-delete, got %+v", results)
	}
	e, ok := iam.AsError(results[0].Err)
	if !ok || e.Code() != "internal_error" {
		t.Fatalf("checkSelfDeletion did not fail closed with internal_error: got %v (iam.Error=%v)", results[0].Err, ok)
	}
	if checked {
		t.Fatal("DeletionCheck ran despite UserByID failure")
	}

	// On a live context, DeletionCheck runs and refuses deletion cleanly.
	results, err = f.auth.Users().Delete(t.Context(), who, []string{u.ID})
	noError(t, err)
	if len(results) != 1 || !errors.Is(results[0].Err, iam.ErrDeletionRefused) {
		t.Fatalf("live self-delete = %+v, want ErrDeletionRefused", results)
	}
	if !checked {
		t.Fatal("DeletionCheck was not invoked")
	}
	live, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
	noError(t, err)
	if live.DeletedAt != nil {
		t.Fatal("refused self-delete soft-deleted the user")
	}
}

// assertWithCount signs a passkey assertion with an explicit signature counter.
func (k *softKey) assertWithCount(t *testing.T, challenge string, signCount uint32) map[string]any {
	t.Helper()
	data := clientData(t, "webauthn.get", challenge, ceremonyPlace{})
	rp := sha256.Sum256([]byte(passkeyRPID))
	authData := append([]byte{}, rp[:]...)
	authData = append(authData, byte(0x01|0x04))
	authData = binary.BigEndian.AppendUint32(authData, signCount)
	hash := sha256.Sum256(data)
	digest := sha256.Sum256(append(append([]byte{}, authData...), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	noError(t, err)
	return map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(data),
			"authenticatorData": b64.EncodeToString(authData),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(k.userHandle),
		},
	}
}

// TestAuditPasskeyClonePersistenceAndDeleteLock covers S-M9 (CloneWarning
// persisted without advancing sign_count so higher-counter follow-up logins
// stay refused) and M3 (DeletePasskey acquires the authority lock before
// MFALockUser and cannot race with MFA-required role assignment).
func TestAuditPasskeyClonePersistenceAndDeleteLock(t *testing.T) {
	t.Parallel()
	t.Run("clone_warning_persists_without_advancing_sign_count", func(t *testing.T) {
		f := passkeyFixture(t, nil)
		u := f.user(t)
		key := newSoftKey(t)
		key.register(t, f, f.signIn(t, u).AccessToken, ceremonyPlace{}).want(t, http.StatusCreated, "")

		// First login advances sign_count to 5.
		r := f.call(t, "POST", "/passkeys/login/finish", "", key.assertWithCount(t, beginPasskeyLogin(t, f), 5))
		tokensFrom(t, r, u.ID)

		// Replay / cloned authenticator with non-advancing sign_count (5 <= 5).
		// Unauthenticated login remaps clone detection to invalid_credentials.
		f.call(t, "POST", "/passkeys/login/finish", "", key.assertWithCount(t, beginPasskeyLogin(t, f), 5)).want(t, http.StatusUnauthorized, "invalid_credentials")

		// Verify clone_warning = true is persisted in DB and sign_count stayed 5.
		var signCount int64
		var cloneWarning bool
		noError(t, f.pool.QueryRow(t.Context(),
			`SELECT sign_count, clone_warning FROM `+pgx.Identifier{f.schema, "user_passkeys"}.Sanitize()+` WHERE user_id = $1`,
			u.ID,
		).Scan(&signCount, &cloneWarning))
		if !cloneWarning || signCount != 5 {
			t.Fatalf("after clone detection: sign_count=%d clone_warning=%v, want 5/true", signCount, cloneWarning)
		}

		// Subsequent attempt with a HIGHER counter (6) MUST remain rejected and
		// must NOT advance sign_count.
		f.call(t, "POST", "/passkeys/login/finish", "", key.assertWithCount(t, beginPasskeyLogin(t, f), 6)).want(t, http.StatusUnauthorized, "invalid_credentials")

		noError(t, f.pool.QueryRow(t.Context(),
			`SELECT sign_count, clone_warning FROM `+pgx.Identifier{f.schema, "user_passkeys"}.Sanitize()+` WHERE user_id = $1`,
			u.ID,
		).Scan(&signCount, &cloneWarning))
		if !cloneWarning || signCount != 5 {
			t.Fatalf("after higher-counter retry: sign_count=%d clone_warning=%v, want 5/true", signCount, cloneWarning)
		}

		// Counterless passkey (0 -> 0) continues to work normally.
		counterless := newSoftKey(t)
		counterless.register(t, f, f.signIn(t, u).AccessToken, ceremonyPlace{}).want(t, http.StatusCreated, "")
		tokensFrom(t, counterless.signIn(t, f, ceremonyPlace{}), u.ID)
		tokensFrom(t, counterless.signIn(t, f, ceremonyPlace{}), u.ID)
	})

	t.Run("delete_passkey_acquires_authority_lock_and_preserves_mfa_invariant", func(t *testing.T) {
		var mfaRole iam.Role
		f, log := newTracedFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.FrontendURL = passkeyOrigin
			c.TwoFactor = iam.TwoFactorOptional
			mfaRole = c.Roles.Root.Role("mfaadmin", c.Roles.Root.Users.Read)
			c.Roles.Root.RequireMFA(c.Roles.Root.Users.Read)
		}))
		ctx := t.Context()

		// 1) Verify lock ordering: AdvisoryXactLock precedes MFALockUser in DeletePasskey.
		u1 := f.user(t)
		k1 := newSoftKey(t)
		tok1 := f.signIn(t, u1).AccessToken
		res := k1.register(t, f, tok1, ceremonyPlace{})
		res.want(t, http.StatusCreated, "")
		var pk1 struct {
			ID string `json:"id"`
		}
		decode(t, res.body, &pk1)
		if pk1.ID == "" {
			t.Fatalf("passkey registration returned no id: %s", res.body)
		}

		sent := log.during(ctx, func(traced context.Context) {
			req := httptest.NewRequestWithContext(traced, http.MethodDelete, f.server.URL+f.auth.APIBase()+"/me/sign-in-keys/"+pk1.ID, nil)
			authorize(t, req, tok1)
			rec := httptest.NewRecorder()
			f.auth.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("DELETE /me/sign-in-keys/%s = %d: %s", pk1.ID, rec.Code, rec.Body.String())
			}
		})
		lockIdx := slices.Index(sent, "AdvisoryXactLock")
		mfaIdx := slices.Index(sent, "MFALockUser")
		if lockIdx == -1 || mfaIdx == -1 || lockIdx >= mfaIdx {
			t.Fatalf("DeletePasskey must acquire AdvisoryXactLock before MFALockUser; got queries %v", sent)
		}

		// 2) Race DeletePasskey against granting an MFA-required role: the user
		// must never end up holding mfaRole with zero passkeys.
		for range 5 {
			u := f.user(t)
			k := newSoftKey(t)
			tok := f.signIn(t, u).AccessToken
			r := k.register(t, f, tok, ceremonyPlace{})
			r.want(t, http.StatusCreated, "")
			var pk struct {
				ID string `json:"id"`
			}
			decode(t, r.body, &pk)

			start := make(chan struct{})
			var wg sync.WaitGroup
			var delStatus int
			var delReqErr, grantErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				resp, err := f.request(ctx, http.MethodDelete, "/me/sign-in-keys/"+pk.ID, tok, nil)
				delReqErr = err
				delStatus = resp.status
			}()
			go func() {
				defer wg.Done()
				<-start
				_, grantErr = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(u.ID), mfaRole)
			}()
			close(start)
			wg.Wait()
			noError(t, delReqErr)

			if delStatus == http.StatusNoContent && grantErr == nil {
				t.Fatal("DeletePasskey and MFA-required SetGroupRole both succeeded concurrently, breaking the MFA invariant")
			}
			roles, err := f.auth.Groups().Roles(ctx, iam.RootGroup(), []iam.Subject{iam.UserSubject(u.ID)})
			noError(t, err)
			var remaining int
			noError(t, f.pool.QueryRow(ctx,
				`SELECT count(*) FROM `+pgx.Identifier{f.schema, "user_passkeys"}.Sanitize()+` WHERE user_id = $1`,
				u.ID,
			).Scan(&remaining))
			if roles[iam.UserSubject(u.ID)] == mfaRole && remaining == 0 {
				t.Fatal("user ended up holding MFA-required role with zero passkeys")
			}
		}
	})
}

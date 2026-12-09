package critical_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/open-rails/helpers/message"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/keys"
)

// holds reports whether the target holds the account externalID.
func (s *scimTarget) holds(externalID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.ExternalID == externalID {
			return true
		}
	}
	return false
}

// receivedAt is when the target received externalID's latest state; zero
// for never.
func (s *scimTarget) receivedAt(externalID string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received[externalID]
}

// selectedTarget declares the in-process target "directory" as Selected.
func selectedTarget(target *scimTarget) []authtest.Option {
	return []authtest.Option{authtest.WithConfig(func(c *authkit.Config) {
		c.Provisioning = []authkit.ProvisioningTarget{{Name: "directory", Selected: true}}
	}), authtest.WithDeps(func(d *authkit.Deps) { d.SCIMHandlers = map[string]http.Handler{"directory": target} })}
}

func TestCriticalSelectedProvisioning(t *testing.T) {
	t.Parallel()
	t.Run("AK-J41-C05_a_selected_target_receives_only_the_accounts_selected_for_it", func(t *testing.T) {
		target := newSCIMTarget()
		f := newFixture(t, selectedTarget(target)...)
		f.startFleet(t)
		f.synced(t)
		ctx := t.Context()
		browser, buyer := f.user(t), f.user(t)
		noError(t, f.auth.Provisioning().ProvisionUsers(ctx, "directory", []string{buyer.ID}))
		target.await(t, buyer.ID)
		// A change to an unselected account is never sent: the buyer's later
		// change arrives and the browser's never does.
		renamed := "renamed" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		_, err := f.auth.Users().Update(ctx, iam.SystemIdentity(), browser.ID, iam.UserUpdate{Username: &renamed})
		noError(t, err)
		buyerName := "buyer" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		_, err = f.auth.Users().Update(ctx, iam.SystemIdentity(), buyer.ID, iam.UserUpdate{Username: &buyerName})
		noError(t, err)
		eventually(t, "the buyer's rename at the target", func() bool {
			target.mu.Lock()
			defer target.mu.Unlock()
			for _, u := range target.users {
				if u.ExternalID == buyer.ID && u.UserName == buyerName {
					return true
				}
			}
			return false
		})
		if target.holds(browser.ID) || !target.receivedAt(browser.ID).IsZero() {
			t.Fatal("an account selected for no target was sent to it")
		}
		// Deselecting deletes it there; selecting another sends it.
		noError(t, f.auth.Provisioning().DeprovisionUsers(ctx, "directory", []string{buyer.ID}))
		eventually(t, "the deselected account deleted at the target", func() bool { return !target.holds(buyer.ID) })
		noError(t, f.auth.Provisioning().ProvisionUsers(ctx, "directory", []string{browser.ID}))
		target.await(t, browser.ID)
		// A purged selected account is deleted there.
		rows, err := f.auth.Users().Purge(ctx, []string{browser.ID})
		goodBatch(t, rows, err)
		f.purged(t, browser.ID)
		eventually(t, "the purged account deleted at the target", func() bool { return !target.holds(browser.ID) })
		// An undeclared target takes no selection, and Selected is fixed
		// under the target's name.
		if err := f.auth.Provisioning().ProvisionUsers(ctx, "nowhere", []string{buyer.ID}); err == nil {
			t.Fatal("an undeclared target took a selection")
		}
		everyone := f.cfg
		everyone.Provisioning = []authkit.ProvisioningTarget{{Name: "directory"}}
		startRefused(t, everyone, f.deps, "give it a new name")
	})
	t.Run("AK-J41-C06_contacts_read_a_users_own_accounts_and_the_customers_an_application_pushed", func(t *testing.T) {
		ctx := t.Context()
		billing := newFixture(t)
		merchant, _, _ := billing.ownedGroup(t)
		other, _, _ := billing.ownedGroup(t)
		appIssuer := "https://app-" + uuid.NewString() + ".example"
		_, private, err := ed25519.GenerateKey(rand.Reader)
		noError(t, err)
		signer, err := keys.SignerFromKey("app", "", private)
		noError(t, err)
		jwk := keys.PublicJWK(signer.Public(), signer.KID(), signer.Algorithm())
		app, err := billing.auth.RemoteApps().Upsert(ctx, iam.SystemIdentity(), iam.GroupByID(merchant.ID), iam.RemoteApplication{
			Issuer: appIssuer, Enabled: true, Mode: iam.RemoteApplicationModeStatic, PublicKeys: []iam.RemoteApplicationKey{{KID: signer.KID(), JWK: &jwk}}})
		noError(t, err)
		role, err := billing.auth.Groups().CreateRole(ctx, iam.SystemIdentity(), iam.GroupByID(merchant.ID), iam.NewGroupRole{
			Name: "provisioner", Permissions: []iam.Perm{billing.shop.Directory.Read, billing.shop.Directory.Manage}})
		noError(t, err)
		key, err := billing.auth.APIKeys().Create(ctx, iam.SystemIdentity(), iam.GroupByID(merchant.ID), iam.NewAPIKey{
			Name: "directory", Role: role.Name, ProvisionsFor: app.ID})
		noError(t, err)

		// The application pushes only the account it selects to the billing
		// service's directory, over HTTP.
		shop := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Issuer = appIssuer
			c.Provisioning = []authkit.ProvisioningTarget{{Name: "billing", URL: billing.server.URL + "/directory/scim/v2", BearerToken: key.Secret, Selected: true}}
		}))
		shop.startFleet(t)
		customer, visitor := shop.user(t), shop.user(t)
		noError(t, shop.auth.Provisioning().ProvisionUsers(ctx, "billing", []string{customer.ID}))

		contacts := billing.auth.Contacts()
		pushed := message.Scope{Tenant: merchant.ID, Issuer: appIssuer}
		var found map[string]message.Recipient
		eventually(t, "the pushed customer in the billing service's contacts", func() bool {
			found, err = contacts.Recipients(ctx, pushed, []string{customer.ID, visitor.ID})
			noError(t, err)
			return found[customer.ID].Email != ""
		})
		if got := found[customer.ID]; got.UserID != customer.ID || got.Email != customer.Email || got.Name != customer.Username || got.Phone != "" {
			t.Fatalf("pushed customer read as %+v", got)
		}
		if _, ok := found[visitor.ID]; ok {
			t.Fatal("an account the application never selected is in the billing service's directory")
		}

		// The billing service's own users: verified addresses and the
		// username; another merchant, another issuer and the host's own
		// directory hold none of the pushed customer.
		phone := "+14155550142"
		own, err := billing.auth.Users().Create(ctx, iam.NewUser{Email: "own-" + uuid.NewString() + "@example.com", Username: "own" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12],
			Password: authtest.Password, EmailVerified: true, Phone: phone, PhoneVerified: true})
		noError(t, err)
		unproven, err := billing.auth.Users().Create(ctx, iam.NewUser{Email: "unproven-" + uuid.NewString() + "@example.com", Username: "unproven" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12], Password: authtest.Password})
		noError(t, err)
		mine, err := contacts.Recipients(ctx, message.Scope{}, []string{own.ID, unproven.ID, customer.ID, "not-an-id"})
		noError(t, err)
		if got := mine[own.ID]; got.Email != *own.Email || got.Phone != phone || got.Name != own.Username {
			t.Fatalf("own user read as %+v", got)
		}
		if got := mine[unproven.ID]; got.Email != "" || got.Name == "" {
			t.Fatalf("an unverified address was answered: %+v", got)
		}
		if _, ok := mine[customer.ID]; ok || len(mine) != 2 {
			t.Fatalf("the host's own directory answered %d people, the pushed customer among them", len(mine))
		}
		for _, scope := range []message.Scope{
			{Tenant: other.ID, Issuer: appIssuer}, {Tenant: merchant.ID, Issuer: "https://elsewhere.example"},
			{Tenant: uuid.NewString(), Issuer: appIssuer}, {Tenant: "merchant", Issuer: appIssuer},
		} {
			got, err := contacts.Recipients(ctx, scope, []string{customer.ID})
			noError(t, err)
			if len(got) != 0 {
				t.Fatalf("scope %+v answered the pushed customer", scope)
			}
		}

		// Deselected, the customer leaves the billing service's directory.
		noError(t, shop.auth.Provisioning().DeprovisionUsers(ctx, "billing", []string{customer.ID}))
		eventually(t, "the deselected customer gone from the billing service's contacts", func() bool {
			found, err = contacts.Recipients(ctx, pushed, []string{customer.ID})
			noError(t, err)
			return len(found) == 0
		})
	})
}

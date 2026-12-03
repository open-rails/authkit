package critical_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
)

// This is the forwarding shape of ContentKit's gate memo: preserve Identity
// and the documented request capabilities, without knowing private methods on
// the provider's concrete verified credential.
type actorForwardingVerified struct{ auth.Verified }

func (v actorForwardingVerified) Can(ctx context.Context, scope auth.Scope, permission string) (bool, error) {
	return v.Verified.(auth.PermissionChecker).Can(ctx, scope, permission)
}
func (v actorForwardingVerified) BoundScope() auth.Scope {
	return v.Verified.(auth.Bound).BoundScope()
}
func (v actorForwardingVerified) CheckRecentSignIn(ctx context.Context) error {
	return v.Verified.(auth.RecentSignInChecker).CheckRecentSignIn(ctx)
}

func TestCriticalVerifiedCredentialExpiry(t *testing.T) {
	t.Parallel()
	t.Run("AK-J13-C08_retained_verified_credentials_end_at_their_verified_deadline", func(t *testing.T) {
		const resource = "https://expiry-resource.example"
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Resource = authkit.ResourceConfig{ID: resource}
			c.AuthorizationServer.Resources = []authkit.ResourceServerConfig{{ID: resource, Permissions: []string{"shop:*"}}}
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "expiry-client", RedirectURIs: []string{"https://client.example/callback"}, Resources: []string{resource}}}
		}))
		group, _, _ := f.ownedGroup(t)
		user := f.user(t)
		f.grant(t, group, user, f.reader)
		session := f.signIn(t, user)
		scope, err := f.auth.Scope(t.Context(), iam.GroupByID(group.ID))
		noError(t, err)
		zeroSkew, err := f.auth.NewVerifier([]string{authtest.Issuer}, verify.WithSkew(0), verify.WithPublicURL(proofOrigin))
		noError(t, err)
		for _, sample := range []struct {
			name     string
			provider auth.Authenticator
			skew     time.Duration
			resource bool
			dpop     bool
		}{
			{"native_five_second_leeway", f.auth.Authenticator(), 5 * time.Second, false, false},
			{"host_zero_leeway", zeroSkew.Authenticator(), 0, false, false},
			{"resource_sixty_second_leeway", f.auth.Authenticator(), time.Minute, true, false},
			{"sender_proof_is_not_spent_again", zeroSkew.Authenticator(), 0, false, true},
		} {
			t.Run(sample.name, func(t *testing.T) {
				header, claims := jwtParts(t, session.AccessToken)
				deadline := time.Now().UTC().Truncate(time.Second).Add(4 * time.Second)
				claims["exp"] = deadline.Add(-sample.skew).Unix()
				claims["iat"], claims["auth_time"] = time.Now().Add(-2*time.Minute).Unix(), time.Now().Add(-2*time.Minute).Unix()
				delete(claims, "nbf")
				if sample.resource {
					header["typ"] = "at+jwt"
					claims["aud"], claims["client_id"] = []string{resource}, "expiry-client"
				}
				var sender *authtest.DPoPKey
				if sample.dpop {
					sender = authtest.NewDPoPKey(t)
					claims["cnf"] = map[string]any{"jkt": sender.Thumbprint()}
				}
				if sender == nil {
					delete(claims, "cnf") // a bearer token, verified from outside AuthKit
				}
				token := signJWT(t, keys.SignerFor(f.deps.KeySource, ""), header, claims)
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proofOrigin+"/stream", nil)
				noError(t, err)
				authorize(t, request, token)
				if sender != nil {
					request.Header.Set("Authorization", "DPoP "+token)
					request.Header.Set("DPoP", sender.Proof(t, http.MethodGet, request.URL.String(), token, ""))
				}
				verified, err := sample.provider.Authenticate(request)
				noError(t, err)
				credential, ok := verified.(auth.CredentialChecker)
				if !ok {
					t.Fatal("live user credential does not expose CredentialChecker")
				}
				actors := []auth.Verified{verified}
				if !sample.resource {
					actors = append(actors, actorForwardingVerified{verified})
					state, ok := iam.StateOf(verified.Identity())
					if !ok || !state.ValidUntil().Equal(deadline) {
						t.Fatalf("native credential lost its accepting verifier deadline: %v", state.ValidUntil())
					}
					// Until is a narrowing constructor: neither zero nor a later
					// deadline can erase the original bound or revive an expired one.
					preserved := iam.Until(iam.Until(verified.Identity(), time.Time{}), deadline.Add(time.Hour))
					preservedState, ok := iam.StateOf(preserved)
					if !ok || !preservedState.ValidUntil().Equal(deadline) {
						t.Fatal("zero or later deadline extended a verified credential")
					}
					earlier := deadline.Add(-time.Hour)
					constrained := iam.PinnedTo(iam.Within(verified.Identity(), f.read), group.ID)
					narrowed := iam.Until(constrained, earlier)
					narrowed = iam.Until(iam.Until(narrowed, time.Time{}), deadline.Add(time.Hour))
					narrowedState, ok := iam.StateOf(narrowed)
					beforeSession, beforeHasSession := state.Session()
					afterSession, afterHasSession := narrowedState.Session()
					if !ok || !narrowedState.ValidUntil().Equal(earlier) || narrowedState.ID() != state.ID() ||
						narrowedState.TenantID() != state.TenantID() || beforeSession != afterSession || beforeHasSession != afterHasSession ||
						narrowedState.Group() != group.ID || !narrowedState.CeilingCovers(f.read) || narrowedState.CeilingCovers(f.write) {
						t.Fatal("deadline narrowing changed source identity, session, group or permission ceilings")
					}
					if _, err := f.auth.ResolveTenantActor(t.Context(), actorIdentityOnly{narrowed}); !errors.Is(err, auth.ErrExpired) {
						t.Fatalf("narrowed expired credential regained actor authority: %v", err)
					}
				} else {
					// Resource provenance must not become native IAM permission
					// authority merely to support Identity-preserving wrappers.
					if _, ok := iam.StateOf(verified.Identity()); ok {
						t.Fatal("resource credential acquired native IAM authority state")
					}
					if _, err := f.auth.ResolveTenantActor(t.Context(), actorForwardingVerified{verified}); !errors.Is(err, auth.ErrForbidden) {
						t.Fatalf("wrapped resource credential acquired native source authority: %v", err)
					}
				}
				can := verified.(auth.PermissionChecker)
				direct := verified.(auth.DirectPermissionChecker)
				recent := verified.(auth.RecentSignInChecker)
				for range 2 {
					noError(t, credential.CheckCredential(t.Context()))
					for _, credential := range actors {
						actor, err := f.auth.ResolveTenantActor(t.Context(), credential)
						noError(t, err)
						if actor.AccountID != user.ID || actor.TenantID != f.tenant {
							t.Fatalf("retained credential resolved wrong source account: %+v", actor)
						}
					}
					allowed, err := can.Can(t.Context(), scope, f.read.String())
					noError(t, err)
					if !allowed {
						t.Fatal("valid retained credential lost its actual group permission")
					}
					allowed, err = direct.CanDirect(t.Context(), scope, f.read.String())
					noError(t, err)
					if !allowed {
						t.Fatal("valid retained credential lost its direct grant")
					}
					noError(t, recent.CheckRecentSignIn(t.Context()))
				}
				if sender != nil {
					if _, err := sample.provider.Authenticate(request); !errors.Is(err, auth.ErrUnauthenticated) {
						t.Fatal("positive replay control did not spend the original DPoP proof")
					}
				}
				if remaining := time.Until(deadline.Add(25 * time.Millisecond)); remaining > 0 {
					time.Sleep(remaining)
				}
				if err := credential.CheckCredential(t.Context()); !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrExpired) {
					t.Errorf("credential checker survived original verified expiry: %v", err)
				}
				for _, credential := range actors {
					actor, err := f.auth.ResolveTenantActor(t.Context(), credential)
					if actor != (iam.TenantActor{}) || !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrExpired) {
						t.Errorf("source actor survived verified deadline: actor=%+v err=%v", actor, err)
					}
				}
				for _, target := range []auth.Scope{scope, {}} {
					for name, check := range map[string]func() (bool, error){
						"Can":       func() (bool, error) { return can.Can(t.Context(), target, f.read.String()) },
						"CanDirect": func() (bool, error) { return direct.CanDirect(t.Context(), target, f.read.String()) },
					} {
						allowed, err := check()
						if allowed || !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrExpired) {
							t.Errorf("%s retained authority past verified deadline: allowed=%v err=%v", name, allowed, err)
						}
					}
				}
				if err := recent.CheckRecentSignIn(t.Context()); !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrExpired) {
					t.Errorf("recent-sign-in check accepted expired credential: %v", err)
				}
			})
		}
		// Lifetime checks do not impose a new recent-sign-in requirement on
		// ordinary source-account resolution.
		stale := authtest.StaleSession(t, f.auth, session.AccessToken)
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proofOrigin+"/account", nil)
		noError(t, err)
		authorize(t, request, stale)
		verified, err := f.auth.Authenticator().Authenticate(request)
		noError(t, err)
		if err := verified.(auth.RecentSignInChecker).CheckRecentSignIn(t.Context()); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Fatalf("stale sign-in control did not require step-up: %v", err)
		}
		actor, err := f.auth.ResolveTenantActor(t.Context(), verified)
		noError(t, err)
		noError(t, verified.(auth.CredentialChecker).CheckCredential(t.Context()))
		if actor.AccountID != user.ID || actor.TenantID != f.tenant {
			t.Fatalf("valid credential with old sign-in lost its source account: %+v", actor)
		}
	})
}

package critical_test

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"golang.org/x/crypto/bcrypt"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/devicekey"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/password"
	"github.com/open-rails/authkit/verify"
)

func TestAuditEphemeralSwapDoesNotResurrectDeletedKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()

	conn, err := f.pool.Acquire(ctx)
	noError(t, err)
	defer conn.Release()
	_, err = conn.Exec(ctx, "SET search_path TO "+pgx.Identifier{f.schema}.Sanitize()+", public")
	noError(t, err)
	q := db.New(conn)

	const key = "audit:cas:deleted-key"
	v1 := []byte(`{"gen":1}`)
	v2 := []byte(`{"gen":2}`)
	v3 := []byte(`{"gen":3}`)
	ttl := (5 * time.Minute).Microseconds()

	// Create-if-absent inserts once and refuses while unexpired.
	n, err := q.EphemeralCreateIfAbsent(ctx, db.EphemeralCreateIfAbsentParams{Key: key, Value: v1, TtlUs: ttl})
	noError(t, err)
	if n != 1 {
		t.Fatalf("EphemeralCreateIfAbsent inserted %d rows, want 1", n)
	}
	n, err = q.EphemeralCreateIfAbsent(ctx, db.EphemeralCreateIfAbsentParams{Key: key, Value: v2, TtlUs: ttl})
	noError(t, err)
	if n != 0 {
		t.Fatalf("EphemeralCreateIfAbsent overwrote live key (%d rows)", n)
	}

	// Swap updates when expected matches, refuses when expected mismatches.
	n, err = q.EphemeralSwap(ctx, db.EphemeralSwapParams{Key: key, Value: v2, TtlUs: ttl, Expected: v3})
	noError(t, err)
	if n != 0 {
		t.Fatalf("EphemeralSwap matched wrong expected value (%d rows)", n)
	}
	n, err = q.EphemeralSwap(ctx, db.EphemeralSwapParams{Key: key, Value: v2, TtlUs: ttl, Expected: v1})
	noError(t, err)
	if n != 1 {
		t.Fatalf("EphemeralSwap failed on matching expected value (%d rows)", n)
	}

	// S-H2: Deleting the key and calling EphemeralSwap with the previously observed
	// value must affect 0 rows and MUST NOT resurrect the deleted key.
	noError(t, q.EphemeralDelete(ctx, key))
	n, err = q.EphemeralSwap(ctx, db.EphemeralSwapParams{Key: key, Value: v3, TtlUs: ttl, Expected: v2})
	noError(t, err)
	if n != 0 {
		t.Fatalf("EphemeralSwap resurrected a deleted key (%d rows)", n)
	}
	if _, err := q.EphemeralGet(ctx, key); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("deleted key became readable after EphemeralSwap: err=%v", err)
	}
}

func TestAuditProvisioningSelectedPreservedOnReregistration(t *testing.T) {
	t.Parallel()
	target := newSCIMTarget()
	f := newFixture(t, selectedTarget(target)...)
	fleet, _ := f.startCountedFleet(t)
	f.synced(t)
	ctx := t.Context()

	unselected := f.user(t)
	selected := f.user(t)
	noError(t, f.auth.Provisioning().ProvisionUsers(ctx, "directory", []string{selected.ID}))
	target.await(t, selected.ID)

	// Simulate an older-config replica pruning the target row from provisioning_targets.
	_, err := f.pool.Exec(ctx, "DELETE FROM "+pgx.Identifier{f.schema}.Sanitize()+".provisioning_targets WHERE issuer = $1 AND name = $2", f.cfg.Issuer, "directory")
	noError(t, err)

	// Trigger a provisioning run directly on the target's queue.
	runs := f.ownedJobs(t, fleet, "authkit_provisioning")
	if len(runs) == 0 {
		t.Fatal("expected at least one prior provisioning job")
	}
	inserted, err := fleet.Insert(ctx, canaryArgs{Schema: f.schema, Issuer: f.cfg.Issuer, Target: "directory"},
		&river.InsertOpts{Queue: runs[0].Queue})
	noError(t, err)
	eventually(t, "re-registration provisioning job completed", func() bool {
		job, err := fleet.JobGet(ctx, inserted.Job.ID)
		noError(t, err)
		return job.State == "completed"
	})

	// E-C2: The re-registered target row must keep selected=true and must NEVER
	// push unselected accounts to the SCIM receiver.
	var sel bool
	err = f.pool.QueryRow(ctx, "SELECT selected FROM "+pgx.Identifier{f.schema}.Sanitize()+".provisioning_targets WHERE issuer = $1 AND name = $2", f.cfg.Issuer, "directory").Scan(&sel)
	noError(t, err)
	if !sel {
		t.Fatal("re-registered selected provisioning target lost selected=true")
	}
	if target.holds(unselected.ID) || !target.receivedAt(unselected.ID).IsZero() {
		t.Fatal("unselected account was pushed after provisioning target re-registration")
	}
}

func TestAuditProvisioningBlocksRedirectsAndNonLoopbackHTTP(t *testing.T) {
	t.Parallel()

	// Non-loopback http:// provisioning targets are rejected as misconfigured.
	fBad := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
		c.Provisioning = []authkit.ProvisioningTarget{{Name: "insecure", URL: "http://partner.example/scim/v2", BearerToken: "secret"}}
	}))
	targets, err := fBad.auth.Provisioning().Targets(t.Context())
	noError(t, err)
	if len(targets) != 1 || targets[0].LastError == nil || !strings.Contains(*targets[0].LastError, "https") {
		t.Fatalf("expected non-loopback http provisioning target to be refused, got %+v", targets)
	}

	// S-H6: Outbound SCIM client must not follow 307 redirects (which would leak Authorization).
	var sinkHits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	var redirHits atomic.Int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ServiceProviderConfig" {
			w.Header().Set("Content-Type", "application/scim+json")
			_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"]}`))
			return
		}
		redirHits.Add(1)
		http.Redirect(w, r, sink.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
		c.Provisioning = []authkit.ProvisioningTarget{{Name: "redir", URL: redirector.URL, BearerToken: "secret-scim-bearer"}}
	}))
	f.startFleet(t)
	_ = f.user(t)

	eventually(t, "redirector hit and target marked failing", func() bool {
		if redirHits.Load() == 0 {
			return false
		}
		ts, err := f.auth.Provisioning().Targets(t.Context())
		noError(t, err)
		return len(ts) == 1 && ts[0].FailingSince != nil
	})
	if got := sinkHits.Load(); got != 0 {
		t.Fatalf("provisioning client followed redirect to sink (%d requests)", got)
	}
}

func TestAuditDeviceKeyBackupCodeAndIdempotentLogout(t *testing.T) {
	t.Parallel()
	f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
		c.TwoFactor = iam.TwoFactorOptional
		mountGroups(c, iam.RouteDeviceKeys)
	}))
	u := f.user(t)
	session := f.signIn(t, u)
	_, created := f.totp(t, session.AccessToken)
	if len(created.Backup) == 0 || !strings.Contains(created.Backup[0], "-") {
		t.Fatalf("expected dashed backup codes, got %v", created.Backup)
	}

	machine, err := devicekey.NewClient(f.server.URL+f.auth.APIBase(), f.server.Client())
	noError(t, err)
	priv1, err := mldsa.GenerateKey(mldsa.MLDSA65())
	noError(t, err)

	e1, err := machine.BeginEnrollment(t.Context(), u.Email, priv1.PublicKey(), "backup-code-device")
	noError(t, err)
	code1 := f.out.Last(t, iam.MessageVerification, u.Email).Code

	// Without a second factor, MFA-protected account requires one.
	if _, err := machine.FinishEnrollment(t.Context(), e1, priv1, code1, ""); err == nil {
		t.Fatal("device key enrolled on MFA account without second factor")
	}

	// E-H1: A dashed, lowercase backup code must normalize and succeed.
	dashedLower := strings.ToLower(created.Backup[0])
	enrolled, err := machine.FinishEnrollment(t.Context(), e1, priv1, code1, dashedLower)
	noError(t, err)
	if enrolled.DeviceKey.ID == "" || enrolled.AccessToken == "" {
		t.Fatalf("expected enrolled device key session, got %+v", enrolled)
	}

	// The spent backup code must not work a second time.
	priv2, err := mldsa.GenerateKey(mldsa.MLDSA65())
	noError(t, err)
	e2, err := machine.BeginEnrollment(t.Context(), u.Email, priv2.PublicKey(), "second-device")
	noError(t, err)
	code2 := f.out.Last(t, iam.MessageVerification, u.Email).Code
	if _, err := machine.FinishEnrollment(t.Context(), e2, priv2, code2, dashedLower); err == nil {
		t.Fatal("spent backup code enrolled a second device key")
	}

	// E-H2: DELETE /logout with a device-key token is idempotent even after the key
	// is already revoked or purged from user_device_keys.
	f.call(t, "DELETE", "/logout", enrolled.AccessToken, nil).want(t, http.StatusNoContent, "")
	f.call(t, "DELETE", "/logout", enrolled.AccessToken, nil).want(t, http.StatusNoContent, "")
	_, err = f.pool.Exec(t.Context(), "DELETE FROM "+pgx.Identifier{f.schema}.Sanitize()+".user_device_keys WHERE id = $1", enrolled.DeviceKey.ID)
	noError(t, err)
	f.call(t, "DELETE", "/logout", enrolled.AccessToken, nil).want(t, http.StatusNoContent, "")
}

func TestAuditDeviceKeyEnrollmentRejectsBannedUserAfterBegin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
		c.TwoFactor = iam.TwoFactorOptional
		mountGroups(c, iam.RouteDeviceKeys)
	}))
	machine, err := devicekey.NewClient(f.server.URL+f.auth.APIBase(), f.server.Client())
	noError(t, err)

	// Case 1: Account does not exist at Begin, is created with MFA before Finish.
	const raceEmail = "device-race-mfa@example.com"
	priv1, err := mldsa.GenerateKey(mldsa.MLDSA65())
	noError(t, err)
	e1, err := machine.BeginEnrollment(t.Context(), raceEmail, priv1.PublicKey(), "race-key")
	noError(t, err)
	code1 := f.out.Last(t, iam.MessageVerification, raceEmail).Code

	raceUser, err := f.auth.Users().Create(t.Context(), iam.NewUser{
		Email: raceEmail, EmailVerified: true, Username: "deviceracemfa", Password: authtest.Password,
	})
	noError(t, err)
	raceTokens := f.signIn(t, authtest.User{ID: raceUser.ID, Email: raceEmail, Password: authtest.Password})
	_, _ = f.totp(t, raceTokens.AccessToken)

	if _, err := machine.FinishEnrollment(t.Context(), e1, priv1, code1, ""); err == nil {
		t.Fatal("device key enrolled without MFA on account created with MFA after Begin")
	}
	keys, err := f.auth.Sessions().DeviceKeys(t.Context(), raceUser.ID)
	noError(t, err)
	if len(keys) != 0 {
		t.Fatalf("expected 0 device keys after refused race enrollment, got %d", len(keys))
	}

	// Case 2: Existing account is banned between Begin and Finish.
	u := f.user(t)
	priv2, err := mldsa.GenerateKey(mldsa.MLDSA65())
	noError(t, err)
	e2, err := machine.BeginEnrollment(t.Context(), u.Email, priv2.PublicKey(), "banned-key")
	noError(t, err)
	code2 := f.out.Last(t, iam.MessageVerification, u.Email).Code
	noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), u.ID, iam.Ban{}))

	if _, err := machine.FinishEnrollment(t.Context(), e2, priv2, code2, ""); err == nil {
		t.Fatal("banned user enrolled a device key")
	}
	keys, err = f.auth.Sessions().DeviceKeys(t.Context(), u.ID)
	noError(t, err)
	if len(keys) != 0 {
		t.Fatalf("expected 0 device keys for banned user, got %d", len(keys))
	}
}

func TestAuditPasswordResetSurvivesPolicyFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	u := f.user(t)
	token := f.resetProof(t, u.Email)

	// E-H3: A password policy violation must NOT consume/destroy the reset token.
	r := f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": token, "new_password": "short"})
	if r.status != http.StatusBadRequest {
		t.Fatalf("weak password answered %d %s, want 400", r.status, r.body)
	}

	// Retrying with the SAME reset token and a strong password must succeed.
	const nextPassword = "Reset-survives-policy-failure-99!"
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": token, "new_password": nextPassword}).want(t, http.StatusNoContent, "")

	// Reusing the token after a successful reset must still be refused.
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": token, "new_password": "Another-valid-password-100!"}).want(t, http.StatusBadRequest, "invalid_link")

	u.Password = nextPassword
	f.signIn(t, u)
}

func TestAuditBcryptRejectsOver72Bytes(t *testing.T) {
	t.Parallel()
	prefix72 := strings.Repeat("a", 72)
	hash, err := bcrypt.GenerateFromPassword([]byte(prefix72), bcrypt.MinCost)
	noError(t, err)

	ok, err := password.VerifyBcrypt(t.Context(), string(hash), prefix72)
	noError(t, err)
	if !ok {
		t.Fatal("exact 72-byte password failed VerifyBcrypt")
	}

	// S-M8: A >72-byte password with a wrong suffix must never verify via bcrypt truncation.
	ok, err = password.VerifyBcrypt(t.Context(), string(hash), prefix72+"-wrong-suffix")
	noError(t, err)
	if ok {
		t.Fatal("VerifyBcrypt accepted a >72-byte password with a wrong suffix")
	}
}

func TestAuditOAuthRefreshEnforcesLiveMFA(t *testing.T) {
	t.Parallel()
	const secret = "a confidential client's secret of at least 32 bytes"
	const redirect = "https://client.example/callback"
	const api = "https://api.example"

	as := authtest.NewAuthorizationServer(t, authtest.WithConfig(func(c *authkit.Config) {
		c.TwoFactor = iam.TwoFactorOptional
		c.AuthorizationServer.Resources = []authkit.ResourceServerConfig{{ID: api, Scopes: []string{"orders:read"}}}
		c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{
			{ID: "web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect}, Resources: []string{api},
				GrantTypes: []authkit.OAuthGrantType{authkit.GrantAuthorizationCode, authkit.GrantRefreshToken}},
		}
	}))

	u := authtest.NewUser(t, as.Client)
	signedIn := authtest.SignIn(t, as.Client, u)
	key := authtest.NewDPoPKey(t)
	flow := authtest.CodeFlow{ClientID: "web", ClientSecret: secret, RedirectURI: redirect, Resource: api, Scopes: []string{"openid", "orders:read"}, DPoP: key}

	verifier := randomText(t)
	state := randomText(t)
	callback, err := url.Parse(as.Approve(t, signedIn.AccessToken, as.BeginAuthorization(t, flow, verifier, state)))
	noError(t, err)
	status, raw := as.Token(t, authtest.TokenRequest{
		ClientID: "web", ClientSecret: secret, DPoP: key,
		Params: url.Values{
			"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")},
			"redirect_uri": {redirect}, "code_verifier": {verifier}, "resource": {api},
		},
	})
	var first oauthAnswer
	decode(t, raw, &first)
	if status != http.StatusOK || first.RefreshToken == "" {
		t.Fatalf("code exchange answered %d %s", status, raw)
	}

	// Refresh succeeds while MFA is not required.
	status, raw = as.Token(t, authtest.TokenRequest{
		ClientID: "web", ClientSecret: secret, DPoP: key,
		Params: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}},
	})
	var second oauthAnswer
	decode(t, raw, &second)
	if status != http.StatusOK || second.RefreshToken == "" {
		t.Fatalf("pre-MFA refresh answered %d %s", status, raw)
	}

	// Now require MFA on the account: the non-MFA session must NOT continue
	// minting RFC 9068 tokens on refresh.
	requireMFA := true
	_, err = as.Client.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{MFARequired: &requireMFA})
	noError(t, err)

	status, raw = as.Token(t, authtest.TokenRequest{
		ClientID: "web", ClientSecret: secret, DPoP: key,
		Params: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second.RefreshToken}},
	})
	var refusedResp oauthAnswer
	decode(t, raw, &refusedResp)
	if status != http.StatusBadRequest || refusedResp.Error != "invalid_grant" || refusedResp.AccessToken != "" {
		t.Fatalf("post-MFA refresh answered %d %s, want 400 invalid_grant", status, raw)
	}
}

type failingCanAuthority struct {
	verify.Authority
	canErr error
}

func (a failingCanAuthority) Can(context.Context, auth.Identity, iam.GroupRef, iam.Perm) (bool, error) {
	return false, a.canErr
}

func TestAuditRequirePermissionPreservesOperationalErrorAs500(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	g, _, _ := f.ownedGroup(t)
	u := f.user(t)
	session := f.signIn(t, u)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
	r = r.WithContext(verify.WithGroup(r.Context(), iam.GroupByID(g.ID)))
	authtest.Authorize(t, f.auth, r, session.AccessToken)

	w := httptest.NewRecorder()
	authz := failingCanAuthority{Authority: f.auth, canErr: errors.New("db connection reset")}
	verify.RequirePermission(authz, f.read)(http.NotFoundHandler()).ServeHTTP(w, r)

	// E-H7: Operational DB errors from Can must surface as 500 internal_error,
	// not be silently swallowed into 403 forbidden.
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("RequirePermission on operational Can error answered %d %s, want 500", w.Code, w.Body.String())
	}
	var env iam.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Error.Code != "internal_error" {
		t.Fatalf("unexpected error body: %s", w.Body.String())
	}
}

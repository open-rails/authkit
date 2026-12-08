package critical_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/httpapi"
	"github.com/open-rails/authkit/internal/testclock"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
)

type auditReplayClaim struct {
	key string
	ttl time.Duration
}

type auditReplayRecorder struct {
	mu     sync.Mutex
	spent  map[string]time.Time
	claims []auditReplayClaim
	count  atomic.Int64
}

func newAuditReplayRecorder() *auditReplayRecorder {
	return &auditReplayRecorder{spent: map[string]time.Time{}}
}

var _ verify.ReplayStore = (*auditReplayRecorder)(nil)

func (r *auditReplayRecorder) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	r.count.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.claims = append(r.claims, auditReplayClaim{key: key, ttl: ttl})
	now := time.Now()
	if exp, ok := r.spent[key]; ok && exp.After(now) {
		return false, nil
	}
	r.spent[key] = now.Add(ttl)
	return true, nil
}

func (r *auditReplayRecorder) findClaim(prefix string) (auditReplayClaim, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.claims) - 1; i >= 0; i-- {
		if strings.HasPrefix(r.claims[i].key, prefix) {
			return r.claims[i], true
		}
	}
	return auditReplayClaim{}, false
}

func forgedUnsignedDPoPToken(t *testing.T, jkt string) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT"})
	noError(t, err)
	payload, err := json.Marshal(map[string]any{
		"iss": authtest.Issuer,
		"sub": uuid.NewString(),
		"cnf": map[string]any{"jkt": jkt},
	})
	noError(t, err)
	return base64.RawURLEncoding.EncodeToString(hdr) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("forged-signature"))
}

func TestAuditDPoPTokens(t *testing.T) {
	t.Parallel()

	t.Run("S-C2_unsigned_Authorization_DPoP_rejected_on_token_and_signin", func(t *testing.T) {
		f, victimKey, u, tokens := proofFixture(t, nil)
		if tokens.RefreshToken == nil || *tokens.RefreshToken == "" {
			t.Fatal("missing refresh token from proofFixture")
		}
		forged := forgedUnsignedDPoPToken(t, victimKey.Thumbprint())
		attackerKey := authtest.NewDPoPKey(t)

		rawPost := func(path string, body any, headers http.Header) response {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+f.auth.APIBase()+path, nil)
			noError(t, err)
			body = f.refreshToCookie(req, path, body)
			data, err := json.Marshal(body)
			noError(t, err)
			req.Body = io.NopCloser(strings.NewReader(string(data)))
			req.ContentLength = int64(len(data))
			req.Header.Set("Content-Type", "application/json")
			for k, vals := range headers {
				req.Header[k] = append([]string(nil), vals...)
			}
			res, err := f.server.Client().Do(req)
			noError(t, err)
			defer res.Body.Close()
			raw, err := io.ReadAll(res.Body)
			noError(t, err)
			return response{status: res.StatusCode, header: res.Header, body: f.refreshFromCookie(res.Header, raw)}
		}

		// 1) POST /token with unsigned Authorization: DPoP <forged> and NO DPoP proof must be refused.
		rawPost("/token",
			map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken},
			http.Header{"Authorization": {"DPoP " + forged}}).want(t, http.StatusUnauthorized, "sender_proof_required")

		// 2) POST /token with unsigned Authorization: DPoP <forged> AND attacker's DPoP proof must be refused
		//    (signInKey ignores Authorization, verifies attacker's proof, and refreshProof rejects key mismatch).
		rawPost("/token",
			map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken},
			http.Header{
				"Authorization": {"DPoP " + forged},
				"DPoP":          {attackerKey.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/token", "", "")},
			}).want(t, http.StatusUnauthorized, "sender_proof_required")

		// 3) POST /password/login with unsigned Authorization: DPoP <forged> and NO DPoP proof must be refused.
		rawPost("/password/login",
			map[string]string{"identifier": u.Email, "password": u.Password},
			http.Header{"Authorization": {"DPoP " + forged}}).want(t, http.StatusUnauthorized, "sender_proof_required")

		// 4) POST /register with unsigned Authorization: DPoP <forged> and NO DPoP proof must be refused.
		rawPost("/register",
			map[string]string{"email": "forged-" + uuid.NewString() + "@example.com", "password": authtest.Password},
			http.Header{"Authorization": {"DPoP " + forged}}).want(t, http.StatusUnauthorized, "sender_proof_required")

		// 5) Control: legitimate refresh with victim's real DPoP proof still works and stays bound to victimKey.
		r := rawPost("/token",
			map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken},
			http.Header{"DPoP": {victimKey.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/token", "", "")}})
		rotated := tokensFrom(t, r, u.ID)
		_, claims := jwtParts(t, rotated.AccessToken)
		cnf, ok := claims["cnf"].(map[string]any)
		if !ok || cnf["jkt"] != victimKey.Thumbprint() {
			t.Fatalf("rotated access token lost DPoP binding: %v", claims["cnf"])
		}

		// 6) Authenticated MFA enrollment control: POST /me/2fa/factors receives DPoP key from verified claims.
		mf := mfaFixture(t, iam.TwoFactorRequired)
		mu := mf.user(t)
		enrollKey := newFixtureKey(t)
		loginResp, err := mf.requestHeaders(t.Context(), "POST", "/password/login", "",
			map[string]string{"identifier": mu.Email, "password": mu.Password},
			http.Header{"DPoP": {enrollKey.Proof(t, "POST", authtest.Issuer+mf.auth.APIBase()+"/password/login", "", "")}})
		noError(t, err)
		loginResp.want(t, http.StatusOK, "")
		var ar struct {
			Status     string `json:"status"`
			Enrollment struct {
				TokenSet iam.TokenSet `json:"token_set"`
			} `json:"enrollment"`
		}
		decode(t, loginResp.body, &ar)
		if ar.Status != "enrollment_required" || ar.Enrollment.TokenSet.AccessToken == "" {
			t.Fatalf("expected enrollment_required, got %s", loginResp.body)
		}
		enrollTok := ar.Enrollment.TokenSet.AccessToken
		setupResp, err := mf.requestHeaders(t.Context(), "POST", "/me/2fa/setup", "",
			map[string]string{"method": "totp"},
			http.Header{
				"Authorization": {"DPoP " + enrollTok},
				"DPoP":          {enrollKey.Proof(t, "POST", authtest.Issuer+mf.auth.APIBase()+"/me/2fa/setup", enrollTok, "")},
			})
		noError(t, err)
		setupResp.want(t, http.StatusOK, "")
		var setup struct {
			Secret string `json:"secret"`
		}
		decode(t, setupResp.body, &setup)
		factorResp, err := mf.requestHeaders(t.Context(), "POST", "/me/2fa/factors", "",
			map[string]any{"method": "totp", "code": authtest.TOTPCode(t, setup.Secret, time.Now()), "default": true},
			http.Header{
				"Authorization": {"DPoP " + enrollTok},
				"DPoP":          {enrollKey.Proof(t, "POST", authtest.Issuer+mf.auth.APIBase()+"/me/2fa/factors", enrollTok, "")},
			})
		noError(t, err)
		factorResp.want(t, http.StatusCreated, "")
		var created struct {
			Auth *struct {
				TokenSet *iam.TokenSet `json:"token_set"`
			} `json:"auth"`
		}
		decode(t, factorResp.body, &created)
		if created.Auth == nil || created.Auth.TokenSet == nil || created.Auth.TokenSet.AccessToken == "" {
			t.Fatalf("enrollment completion did not issue a session: %s", factorResp.body)
		}
		_, enrolledClaims := jwtParts(t, created.Auth.TokenSet.AccessToken)
		enrolledCnf, ok := enrolledClaims["cnf"].(map[string]any)
		if !ok || enrolledCnf["jkt"] != enrollKey.Thumbprint() {
			t.Fatalf("session issued via /me/2fa/factors lost DPoP binding: %v", enrolledClaims["cnf"])
		}
	})

	t.Run("S-H4_rate_limit_runs_before_DPoP_and_capabilities_ignores_DPoP", func(t *testing.T) {
		recorder := newAuditReplayRecorder()
		f := newFixture(t,
			authtest.WithConfig(func(c *authkit.Config) {
				c.HTTP.DirectPeerIP = false
				config.Tune(c, func(tn *config.Tuning) {
					tn.NoRateLimits = false
					tn.RateLimits = map[string]config.RateLimit{"password_login": {Limit: 2, Window: time.Hour}}
				})
			}),
			authtest.WithDeps(func(d *authkit.Deps) {
				d.Replays = recorder
				d.ClientIP = func(*http.Request) string { return "198.51.100.77" }
			}),
		)
		key := authtest.NewDPoPKey(t)

		// 1) Read-only public route GET /capabilities must not verify DPoP or touch the replay store.
		for range 3 {
			r, err := f.requestHeaders(t.Context(), "GET", "/capabilities", "", nil,
				http.Header{"DPoP": {key.Proof(t, "GET", authtest.Issuer+f.auth.APIBase()+"/capabilities", "", "")}})
			noError(t, err)
			r.want(t, http.StatusOK, "")
		}
		if got := recorder.count.Load(); got != 0 {
			t.Fatalf("GET /capabilities invoked DPoP replay store %d times, want 0", got)
		}

		// 2) Exhaust POST /password/login rate limit (Limit=2) with unique valid DPoP proofs; once 429 begins,
		//    subsequent requests must NOT touch the replay store (rate limit runs BEFORE signInKey).
		for range 2 {
			r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "",
				map[string]string{"identifier": "nobody@example.com", "password": "wrong-password-123"},
				http.Header{"DPoP": {key.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/password/login", "", "")}})
			noError(t, err)
			if r.status == http.StatusTooManyRequests {
				t.Fatalf("hit rate limit prematurely on request within budget")
			}
		}
		claimsAfterLimit := recorder.count.Load()
		if claimsAfterLimit != 2 {
			t.Fatalf("expected 2 replay claims within rate-limit budget, got %d", claimsAfterLimit)
		}
		for range 5 {
			r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "",
				map[string]string{"identifier": "nobody@example.com", "password": "wrong-password-123"},
				http.Header{"DPoP": {key.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/password/login", "", "")}})
			noError(t, err)
			r.want(t, http.StatusTooManyRequests, "rate_limited")
		}
		if got := recorder.count.Load(); got != claimsAfterLimit {
			t.Fatalf("rate-limited requests still triggered %d DPoP replay claims after 429", got-claimsAfterLimit)
		}
	})

	t.Run("S-M4_XFF_malformed_hop_and_ipv4_mapped_ipv6", func(t *testing.T) {
		trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		cloudflare := []netip.Prefix{netip.MustParsePrefix("173.245.48.0/20")}
		fn := httpapi.ClientIPFromForwardedHeaders(trusted, cloudflare, slog.Default())

		cases := []struct {
			name       string
			remoteAddr string
			xff        string
			cfIP       string
			want       string
		}{
			{
				name:       "malformed hop fails closed instead of trusting leftmost spoofed IP",
				remoteAddr: "10.0.0.2:443",
				xff:        "198.51.100.10, not-an-ip, 10.0.0.1",
				want:       "10.0.0.2",
			},
			{
				name:       "ipv4-mapped loopback is non-public and fails closed",
				remoteAddr: "10.0.0.2:443",
				xff:        "198.51.100.10, ::ffff:127.0.0.1, 10.0.0.1",
				want:       "10.0.0.2",
			},
			{
				name:       "ipv4-mapped private untrusted hop fails closed",
				remoteAddr: "10.0.0.2:443",
				xff:        "198.51.100.10, ::ffff:192.168.1.5, 10.0.0.1",
				want:       "10.0.0.2",
			},
			{
				name:       "ipv4-mapped trusted proxy hop is skipped properly",
				remoteAddr: "10.0.0.2:443",
				xff:        "203.0.113.5, ::ffff:10.0.0.1",
				want:       "203.0.113.5",
			},
			{
				name:       "ipv4-mapped trusted peer is recognized and normalized",
				remoteAddr: "[::ffff:10.0.0.2]:443",
				xff:        "203.0.113.5",
				want:       "203.0.113.5",
			},
			{
				name:       "ipv4-mapped loopback in CF-Connecting-IP is rejected",
				remoteAddr: "173.245.48.1:443",
				cfIP:       "::ffff:127.0.0.1",
				want:       "173.245.48.1",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.RemoteAddr = tc.remoteAddr
				if tc.xff != "" {
					req.Header.Set("X-Forwarded-For", tc.xff)
				}
				if tc.cfIP != "" {
					req.Header.Set("CF-Connecting-IP", tc.cfIP)
				}
				if got := fn(req); got != tc.want {
					t.Fatalf("ClientIP = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("E-C1_session_freshness_failure_fails_closed", func(t *testing.T) {
		f, key, u, tokens := proofFixture(t, nil)
		cl, err := verifyToken(t, f.auth, tokens.AccessToken)
		noError(t, err)

		// 1) Revoke session: refresh must fail closed (never minting an unbound bearer token).
		noError(t, f.auth.Sessions().Revoke(t.Context(), iam.SystemIdentity(), u.ID, cl.SessionID))
		r, err := f.requestHeaders(t.Context(), "POST", "/token", "",
			map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken},
			http.Header{"DPoP": {key.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/token", "", "")}})
		noError(t, err)
		if r.status != http.StatusUnauthorized {
			t.Fatalf("refresh on revoked session answered %d %s, want 401", r.status, r.body)
		}

		// 2) Revoked session on step-up (MintSessionAccessToken path) must fail closed.
		r, err = f.requestHeaders(t.Context(), "POST", "/me/step-up/password", "",
			map[string]string{"password": u.Password},
			http.Header{
				"Authorization": {"DPoP " + tokens.AccessToken},
				"DPoP":          {key.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/me/step-up/password", tokens.AccessToken, "")},
			})
		noError(t, err)
		r.want(t, http.StatusUnauthorized, "session_revoked")

		// 3) Operational DB failure on SessionFreshness during MintAccessToken must fail closed
		//    (never minting an unbound bearer token).
		f2 := newFixture(t)
		u2 := f2.user(t)
		sess2 := f2.signIn(t, u2)
		cl2, err := verifyToken(t, f2.auth, sess2.AccessToken)
		noError(t, err)
		// Control: live session mint carries cnf.jkt.
		liveMint, err := f2.auth.Sessions().MintAccessToken(t.Context(), u2.ID, iam.AccessTokenOptions{SessionID: cl2.SessionID})
		noError(t, err)
		_, liveClaims := jwtParts(t, liveMint.Value)
		if _, hasCnf := liveClaims["cnf"].(map[string]any); !hasCnf {
			t.Fatalf("live session MintAccessToken lost cnf.jkt: %v", liveClaims)
		}
		// Break refresh_sessions lookup (simulating operational DB error during SessionFreshness)
		// while users table stays intact so getUserByID succeeds and SessionFreshness errors.
		_, err = f2.pool.Exec(t.Context(), "DROP TABLE "+f2.schema+".refresh_sessions CASCADE")
		noError(t, err)
		if tok, err := f2.auth.Sessions().MintAccessToken(t.Context(), u2.ID, iam.AccessTokenOptions{SessionID: cl2.SessionID}); err == nil {
			t.Fatalf("MintAccessToken succeeded with broken refresh_sessions (silent bearer downgrade): %s", tok.Value)
		}
	})

	t.Run("S-H3_private_key_jwt_and_remote_assertion_skew_and_replay", func(t *testing.T) {
		const (
			resource = "https://audit-s-h3-resource.example"
			redirect = "https://audit-s-h3-client.example/callback"
		)
		_, appPriv, err := ed25519.GenerateKey(rand.Reader)
		noError(t, err)
		appSigner, err := keys.SignerFromKey("audit-app-key", "", appPriv)
		noError(t, err)
		appJWK := keys.PublicJWK(appSigner.Public(), appSigner.KID(), appSigner.Algorithm())

		_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
		noError(t, err)
		clientSigner, err := keys.SignerFromKey("audit-client-key", "", clientPriv)
		noError(t, err)
		clientJWK := keys.PublicJWK(clientSigner.Public(), clientSigner.KID(), clientSigner.Algorithm())

		mux := http.NewServeMux()
		jwksSrv := httptest.NewServer(mux)
		t.Cleanup(jwksSrv.Close)
		mux.HandleFunc("GET /client-jwks", serveJSON(map[string]any{"keys": []any{clientJWK}}))

		recorder := newAuditReplayRecorder()
		var merchant iam.Persona
		f := newFixture(t,
			authtest.WithConfig(func(c *authkit.Config) {
				// Loopback issuer allows loopback http jwks_uri for private_key_jwt client testing.
				c.Issuer = "http://127.0.0.1:18080"
				merchant = c.Roles.Persona("merchant", authkit.OAuthClients, authkit.RemoteApplications).Persona
				c.Resource = authkit.ResourceConfig{ID: resource, Scopes: map[string][]string{"customer:self": {}}}
				c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{
					ID:           "base-as-client",
					RedirectURIs: []string{redirect},
					GrantTypes:   []authkit.OAuthGrantType{authkit.GrantAuthorizationCode},
				}}
			}),
			authtest.WithDeps(func(d *authkit.Deps) { d.Replays = recorder }),
		)
		clock := testclock.Wall()
		testclock.Use(f.auth, clock.Now)

		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)

		// --- Part A: RFC 7523 remote assertion ---
		app, err := f.auth.RemoteApps().Upsert(t.Context(), iam.SystemIdentity(), iam.GroupByID(g.ID), iam.RemoteApplication{
			Issuer:     "https://audit-remote-" + uuid.NewString() + ".example",
			Enabled:    true,
			Mode:       iam.RemoteApplicationModeStatic,
			PublicKeys: []iam.RemoteApplicationKey{{KID: appSigner.KID(), JWK: &appJWK}},
		})
		noError(t, err)

		postRemoteAssertion := func(assertion string) (int, []byte) {
			t.Helper()
			form := url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {assertion},
				"scope":      {"customer:self"},
			}
			res, err := f.server.Client().PostForm(f.server.URL+iam.OAuthTokenPath, form)
			noError(t, err)
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			noError(t, err)
			return res.StatusCode, body
		}

		// 1) Assertion expired by 35s (> AssertionSkew=30s, < old default 60s skew) must be rejected.
		now := clock.Now()
		expired35 := signJWT(t, appSigner,
			map[string]any{"alg": appSigner.Algorithm(), "kid": appSigner.KID(), "typ": "JWT"},
			map[string]any{
				"iss": app.Issuer, "sub": "cust-1", "aud": f.cfg.Issuer + iam.OAuthTokenPath,
				"iat": now.Add(-2 * time.Minute).Unix(), "exp": now.Add(-35 * time.Second).Unix(),
				"jti": uuid.NewString(),
			})
		if status, body := postRemoteAssertion(expired35); status != http.StatusBadRequest {
			t.Fatalf("remote assertion at exp+35s was accepted: %d %s", status, body)
		}

		// 2) Valid assertion succeeds once, records replay TTL >= exp-now+AssertionSkew+1s, and cannot replay.
		validExp := now.Add(30 * time.Second)
		validRemote := signJWT(t, appSigner,
			map[string]any{"alg": appSigner.Algorithm(), "kid": appSigner.KID(), "typ": "JWT"},
			map[string]any{
				"iss": app.Issuer, "sub": "cust-1", "aud": f.cfg.Issuer + iam.OAuthTokenPath,
				"iat": now.Unix(), "exp": validExp.Unix(),
				"jti": uuid.NewString(),
			})
		if status, body := postRemoteAssertion(validRemote); status != http.StatusOK {
			t.Fatalf("valid remote assertion failed: %d %s", status, body)
		}
		claim, ok := recorder.findClaim("oauth:assertion:")
		if !ok || claim.ttl < time.Until(validExp)+authflow.AssertionSkew {
			t.Fatalf("remote assertion replay TTL too short: %+v", claim)
		}
		if status, body := postRemoteAssertion(validRemote); status != http.StatusBadRequest {
			t.Fatalf("replayed remote assertion was accepted: %d %s", status, body)
		}
		// Advance testclock past exp+35s: must still be rejected even if replay entry aged out.
		clock.Advance(65 * time.Second)
		if status, body := postRemoteAssertion(validRemote); status != http.StatusBadRequest {
			t.Fatalf("replayed remote assertion at exp+35s was accepted: %d %s", status, body)
		}

		// --- Part B: private_key_jwt client assertion ---
		clock2 := testclock.Wall()
		testclock.Use(f.auth, clock2.Now)
		gc, err := f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), iam.GroupByID(g.ID), iam.NewOAuthClient{
			ClientName:              "Audit Client",
			RedirectURIs:            []string{redirect},
			TokenEndpointAuthMethod: iam.OAuthClientPrivateKeyJWT,
			JWKSURI:                 jwksSrv.URL + "/client-jwks",
			Scope:                   "openid",
		})
		noError(t, err)

		dpopClientKey := authtest.NewDPoPKey(t)
		postClientAssertion := func(assertion string) (int, []byte) {
			t.Helper()
			form := url.Values{
				"grant_type":            {"authorization_code"},
				"code":                  {"nonexistent-code"},
				"redirect_uri":          {redirect},
				"client_id":             {gc.ClientID},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
				"client_assertion":      {assertion},
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+iam.OAuthTokenPath, strings.NewReader(form.Encode()))
			noError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", dpopClientKey.Proof(t, http.MethodPost, f.cfg.Issuer+iam.OAuthTokenPath, "", ""))
			res, err := f.server.Client().Do(req)
			noError(t, err)
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			noError(t, err)
			return res.StatusCode, body
		}

		// 1) private_key_jwt expired by 35s (> AssertionSkew=30s, < old 60s skew) must fail with 401 invalid_client.
		now2 := clock2.Now()
		expiredClient := signJWT(t, clientSigner,
			map[string]any{"alg": clientSigner.Algorithm(), "kid": clientSigner.KID(), "typ": "JWT"},
			map[string]any{
				"iss": gc.ClientID, "sub": gc.ClientID, "aud": f.cfg.Issuer + iam.OAuthTokenPath,
				"iat": now2.Add(-2 * time.Minute).Unix(), "exp": now2.Add(-35 * time.Second).Unix(),
				"jti": uuid.NewString(),
			})
		if status, body := postClientAssertion(expiredClient); status != http.StatusUnauthorized {
			t.Fatalf("private_key_jwt assertion at exp+35s answered %d %s, want 401 invalid_client", status, body)
		}

		// 2) Valid private_key_jwt passes client auth (reaches invalid_grant for bad code), spends jti
		//    with TTL >= exp-now+AssertionSkew+1s, and replay fails client auth with 401 invalid_client.
		clientExp := now2.Add(30 * time.Second)
		validClient := signJWT(t, clientSigner,
			map[string]any{"alg": clientSigner.Algorithm(), "kid": clientSigner.KID(), "typ": "JWT"},
			map[string]any{
				"iss": gc.ClientID, "sub": gc.ClientID, "aud": f.cfg.Issuer + iam.OAuthTokenPath,
				"iat": now2.Unix(), "exp": clientExp.Unix(),
				"jti": uuid.NewString(),
			})
		if status, body := postClientAssertion(validClient); status != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
			t.Fatalf("valid private_key_jwt did not pass client auth: %d %s", status, body)
		}
		clientClaim, ok := recorder.findClaim("client-assertion:")
		if !ok || clientClaim.ttl < time.Until(clientExp)+authflow.AssertionSkew {
			t.Fatalf("client assertion replay TTL too short: %+v", clientClaim)
		}
		if status, body := postClientAssertion(validClient); status != http.StatusUnauthorized {
			t.Fatalf("replayed private_key_jwt was not refused 401: %d %s", status, body)
		}
	})

	t.Run("E-H8_ownToken_skips_external_discovery_for_asserted_token", func(t *testing.T) {
		const resource = proofOrigin + "/audit-owntoken"
		_, appPriv, err := ed25519.GenerateKey(rand.Reader)
		noError(t, err)
		appSigner, err := keys.SignerFromKey("audit-disc-key", "", appPriv)
		noError(t, err)
		appJWK := keys.PublicJWK(appSigner.Public(), appSigner.KID(), appSigner.Algorithm())

		var metadataHits atomic.Int64
		mux := http.NewServeMux()
		issuerSrv := httptest.NewServer(mux)
		t.Cleanup(issuerSrv.Close)
		mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
			metadataHits.Add(1)
			serveJSON(map[string]string{"issuer": issuerSrv.URL, "jwks_uri": issuerSrv.URL + "/jwks"})(w, r)
		})
		mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
			metadataHits.Add(1)
			serveJSON(map[string]any{"keys": []any{appJWK}})(w, r)
		})

		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Resource = authkit.ResourceConfig{ID: resource, Scopes: map[string][]string{"customer:self": {}}}
			c.RemoteApplications = []authkit.RemoteApplicationConfig{{Issuer: issuerSrv.URL}}
		}))
		app, err := f.auth.RemoteApps().Get(t.Context(), iam.AppByIssuer(issuerSrv.URL))
		noError(t, err)

		// Redeem a remote assertion for an asserted own-issuer access token.
		now := time.Now()
		assertion := signJWT(t, appSigner,
			map[string]any{"alg": appSigner.Algorithm(), "kid": appSigner.KID(), "typ": "JWT"},
			map[string]any{
				"iss": app.Issuer, "sub": "customer-42", "aud": f.cfg.Issuer + iam.OAuthTokenPath,
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString(),
			})
		res, err := f.server.Client().PostForm(f.server.URL+iam.OAuthTokenPath, url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {assertion},
			"scope":      {"customer:self"},
		})
		noError(t, err)
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		noError(t, err)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("remote assertion exchange failed: %d %s", res.StatusCode, raw)
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		noError(t, json.Unmarshal(raw, &tok))

		// Shut down the remote issuer completely and bump UpdatedAt so rs.register
		// would fail if ownToken attempted external discovery.
		issuerSrv.Close()
		hitsBefore := metadataHits.Load()
		app.Enabled = true
		_, err = f.auth.RemoteApps().Upsert(t.Context(), iam.SystemIdentity(), iam.RootGroup(), app)
		noError(t, err)

		// Authenticating our own asserted token must succeed without touching the remote issuer!
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, resource+"/data", nil)
		noError(t, err)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		if _, err := f.auth.Authenticator().Authenticate(req); err != nil {
			t.Fatalf("ownToken failed when remote issuer was offline: %v", err)
		}
		if metadataHits.Load() != hitsBefore {
			t.Fatalf("ownToken triggered external metadata/JWKS requests")
		}

		// Disabling the remote application must still immediately refuse the asserted token.
		app.Enabled = false
		_, err = f.auth.RemoteApps().Upsert(t.Context(), iam.SystemIdentity(), iam.RootGroup(), app)
		noError(t, err)
		if _, err := f.auth.Authenticator().Authenticate(req); err == nil {
			t.Fatal("disabled remote application's asserted token was still accepted")
		}
	})
}

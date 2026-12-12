package critical_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/open-rails/authkit"
	authkitgin "github.com/open-rails/authkit/adapters/gin"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/testclock"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
)

// The shipped boundaries a host builds against: compiling this package
// proves them.
var (
	_ authkitgin.Surface = (*authkit.Client)(nil)
	_ verify.Authority   = (*authkit.Client)(nil)
)

func wire(t *testing.T, client *http.Client, method, address, credential, mediaType, body string, headers http.Header) response {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
	noError(t, err)
	if credential != "" {
		authorize(t, r, credential)
	}
	if mediaType != "" {
		r.Header.Set("Content-Type", mediaType)
	}
	for k, v := range headers {
		r.Header[k] = append([]string(nil), v...)
	}
	got, err := client.Do(r)
	noError(t, err)
	defer got.Body.Close()
	data, err := io.ReadAll(got.Body)
	noError(t, err)
	return response{status: got.StatusCode, header: got.Header, body: data}
}

func TestCriticalTransport(t *testing.T) {
	t.Parallel()
	t.Run("AK-J31-C02_real_Gin_keeps_each_authority_gate", func(t *testing.T) {
		f := newFixture(t)
		router := gin.New()
		noError(t, authkitgin.Mount(router, f.auth))
		server := httptest.NewServer(router)
		t.Cleanup(server.Close)
		address := server.URL
		// A host's client of its adapter: sign-ins prove the fixture's key.
		client := &http.Client{Timeout: 10 * time.Second, Transport: f.dpop.Transport(t, f.auth, nil)}
		call := func(method, path, token, body string) response {
			return wire(t, client, method, address+f.auth.APIBase()+path, token, "application/json", body, nil)
		}
		u := f.user(t)
		session := f.signIn(t, u)
		call("GET", "/capabilities", "", "").want(t, 200, "")
		call("GET", "/me", "", "").want(t, 401, "")
		me := call("GET", "/me", session.AccessToken, "")
		me.want(t, 200, "")
		if !bytes.Contains(me.body, []byte(u.ID)) {
			t.Fatal("adapter lost caller identity")
		}
		call("POST", "/verify/confirm", "not-a-token", `{}`).want(t, 401, "")
		call("POST", "/verify/confirm", "", `{"code":"invalid"}`).want(t, 400, "")
		call("GET", "/admin/users", session.AccessToken, "").want(t, 403, "")
		clock := testclock.Wall()
		testclock.Use(f.auth, clock.Now)
		clock.Advance(16 * time.Minute)
		call("DELETE", "/me", session.AccessToken, "").want(t, 401, "step_up_required")
		call("PATCH", "/me", session.AccessToken, `{"preferred_language":"en"}`).want(t, 200, "")
		cl, err := verifyToken(t, f.auth, session.AccessToken)
		noError(t, err)
		noError(t, f.auth.Sessions().Revoke(t.Context(), iam.SystemIdentity(), u.ID, cl.SessionID))
		call("PATCH", "/me", session.AccessToken, `{"preferred_language":"fr"}`).want(t, 401, "session_revoked")
		call("GET", "/me", session.AccessToken, "").want(t, 200, "") // stateless required gate
	})
	t.Run("AK-J31-C03_base_path_HEAD_and_protocol_OPTIONS_are_confined", func(t *testing.T) {
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Issuer = "https://example.com/identity"
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "browser", RedirectURIs: []string{"https://client.example/callback"}}}
		}))
		client := f.server.Client()
		mux := http.NewServeMux()
		noError(t, f.auth.Mount(mux))
		mounted := httptest.NewServer(mux)
		t.Cleanup(mounted.Close)
		wire(t, mounted.Client(), "GET", mounted.URL+f.auth.APIBase()+"/capabilities", "", "", "", nil).want(t, 200, "")
		if f.auth.APIBase() != "/identity/v1" {
			t.Fatal("the issuer's path did not root the API")
		}
		if f.auth.PublicAPIBase() != "https://example.com/identity/v1" {

			t.Fatal("public API address lost the declared issuer/base path")
		}
		get := wire(t, client, "GET", f.server.URL+f.auth.APIBase()+"/capabilities", "", "", "", nil)
		get.want(t, 200, "")
		head := wire(t, client, "HEAD", f.server.URL+f.auth.APIBase()+"/capabilities", "", "", "", nil)
		head.want(t, 200, "")
		if len(head.body) != 0 || head.header.Get("Content-Type") != get.header.Get("Content-Type") {
			t.Fatal("HEAD did not retain GET headers with an empty body")
		}
		jwks := wire(t, client, "GET", f.server.URL+"/identity/.well-known/jwks.json", "", "", "", nil)
		jwks.want(t, 200, "")
		var published keys.JWKS
		decode(t, jwks.body, &published)
		public, err := keys.ParseJWKS(published)
		noError(t, err)
		signer := keys.SignerFor(f.deps.KeySource, "")
		if !reflect.DeepEqual(public[signer.KID()], keys.PublicKey{Key: signer.Public(), Alg: signer.Algorithm()}) {
			t.Fatal("published JWKS cannot identify the configured signing key")
		}
		var raw struct {
			Keys []map[string]json.RawMessage `json:"keys"`
		}
		decode(t, jwks.body, &raw)
		for _, key := range raw.Keys {
			for _, secret := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
				if _, ok := key[secret]; ok {
					t.Fatalf("JWKS published private key material %s", secret)
				}
			}
		}
		for _, p := range []string{"/auth/v1/capabilities", "/v1/capabilities", "/.well-known/jwks.json"} {
			wire(t, client, "GET", f.server.URL+p, "", "", "", nil).want(t, 404, "")
		}
		for _, p := range []string{"token", "revoke", "userinfo"} {
			r := wire(t, client, "OPTIONS", f.server.URL+"/identity/oauth2/"+p, "", "", "", http.Header{"Origin": {"https://client.example"}, "Access-Control-Request-Method": {"POST"}})
			r.want(t, 204, "")
			if r.header.Get("Access-Control-Allow-Origin") != "https://client.example" || len(r.body) != 0 {
				t.Fatal("registered protocol preflight lost its allowed origin")
			}
		}
	})
	t.Run("AK-J31-C04_malformed_requests_do_not_change_account_state", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		token := f.signIn(t, u).AccessToken
		client := f.server.Client()
		for _, row := range []struct {
			name, body, content string
			status              int
			code                string
		}{
			{"truncated", `{"preferred_language":`, "application/json", 400, "invalid_request"},
			{"wrong_media", `{"preferred_language":"fr"}`, "text/plain", 415, "unsupported_media_type"},
			{"two_values", `{"preferred_language":"fr"} {}`, "application/json", 400, "invalid_request"},
			{"oversized", `{"preferred_language":"` + strings.Repeat("x", 2<<20) + `"}`, "application/json", 400, "invalid_request"},
		} {
			t.Run(row.name, func(t *testing.T) {
				wire(t, client, "PATCH", f.server.URL+f.auth.APIBase()+"/me", token, row.content, row.body, nil).want(t, row.status, row.code)
			})
		}
		f.call(t, "GET", "/me/personal-access-tokens?limit=not-an-integer", token, nil).want(t, 400, "invalid_request")
		f.call(t, "GET", "/groups/not-a-uuid/members", token, nil).want(t, 403, "")
		got, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if got.PreferredLanguage != nil {
			t.Fatal("rejected body changed the account")
		}
		f.call(t, "PATCH", "/me", token, map[string]string{"preferred_language": "en"}).want(t, 200, "")
	})
	t.Run("AK-J31-C05_cookie_origin_CORS_and_proxy_headers_cannot_grant_trust", func(t *testing.T) {
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "web", RedirectURIs: []string{"https://client.example/callback"}}}
		}))
		f.server.Close()
		f.server = httptest.NewTLSServer(f.auth.Handler())
		t.Cleanup(f.server.Close)
		u := f.user(t)
		body, _ := json.Marshal(map[string]string{"identifier": u.Email, "password": u.Password})
		address := f.server.URL + f.auth.APIBase() + "/password/login"
		// proved adds a fresh proof of the fixture's key for path.
		proved := func(h http.Header, path string) http.Header {
			h.Set("DPoP", f.dpop.Proof(t, "POST", origin(f.cfg.Issuer)+f.auth.APIBase()+path, "", ""))
			return h
		}
		for _, h := range []http.Header{{"Origin": {"https://attacker.example"}}, {"Origin": {"null"}}, {"Origin": {f.server.URL}, "Sec-Fetch-Site": {"cross-site"}}, {"Origin": {"https://attacker.example"}, "X-Forwarded-Host": {"attacker.example"}, "X-Forwarded-Proto": {"https"}}} {
			r := wire(t, f.server.Client(), "POST", address, "", "application/json", string(body), proved(h, "/password/login"))
			r.want(t, 403, "origin_not_allowed")
			if r.header.Get("Set-Cookie") != "" {
				t.Fatal("rejected origin received a sign-in cookie")
			}
		}
		good := wire(t, f.server.Client(), "POST", address, "", "application/json", string(body), proved(http.Header{"Origin": {f.server.URL}, "Sec-Fetch-Site": {"same-origin"}}, "/password/login"))
		good.want(t, 200, "")
		var signed signInResult
		decode(t, good.body, &signed)
		if signed.Tokens == nil || signed.Tokens.RefreshToken != nil {
			t.Fatal("cookie transport leaked body refresh credentials")
		}
		cookies := (&http.Response{Header: good.header}).Cookies()
		cookie := ""
		for _, c := range cookies {
			if c.Value != "" && c.MaxAge >= 0 && c.HttpOnly && strings.Contains(c.Name, "authkit_rt") {
				if c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
					t.Fatal("refresh cookie scope/protection changed")
				}
				cookie = c.Name + "=" + c.Value
			}
		}
		if cookie == "" {
			t.Fatal("valid origin received no HttpOnly refresh cookie")
		}
		wire(t, f.server.Client(), "POST", f.server.URL+f.auth.APIBase()+"/token", "", "application/json", `{"grant_type":"refresh_token"}`, proved(http.Header{"Origin": {"https://attacker.example"}, "Cookie": {cookie}}, "/token")).want(t, 403, "origin_not_allowed")
		wire(t, f.server.Client(), "POST", f.server.URL+f.auth.APIBase()+"/token", "", "application/json", `{"grant_type":"refresh_token"}`, proved(http.Header{"Origin": {f.server.URL}, "Cookie": {cookie}}, "/token")).want(t, 200, "")
		for _, origin := range []string{"https://client.example", "https://attacker.example"} {
			r := wire(t, f.server.Client(), "OPTIONS", f.server.URL+"/oauth2/token", "", "", "", http.Header{"Origin": {origin}})
			r.want(t, 204, "")
			want := ""
			if origin == "https://client.example" {
				want = origin
			}
			if r.header.Get("Access-Control-Allow-Origin") != want || r.header.Get("Access-Control-Allow-Credentials") != "" {
				t.Fatal("OAuth CORS widened browser authority")
			}
		}
		g := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) {
				tn.RateLimits = map[string]config.RateLimit{"capabilities_read": {Limit: 1, Window: time.Minute}}
			})
		}))
		for i := range 2 {
			r, err := g.requestHeaders(t.Context(), "GET", "/capabilities", "", nil, http.Header{"X-Forwarded-For": {fmt.Sprintf("198.51.100.%d", i+1)}, "CF-Connecting-IP": {fmt.Sprintf("198.51.100.%d", i+1)}})
			noError(t, err)
			if i == 0 {
				r.want(t, 200, "")
			} else {
				r.want(t, 429, "")
			}
		}
	})
	t.Run("AK-J31-C10_a_refresh_token_under_a_retired_cookie_name_is_not_read", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		session := f.signIn(t, u)
		if session.RefreshToken == nil {
			t.Fatal("sign-in set no refresh cookie")
		}
		token := *session.RefreshToken
		sum := sha256.Sum256([]byte(f.cfg.Issuer))
		perIssuer := "authkit_rt_" + hex.EncodeToString(sum[:16])
		for _, name := range []string{"authkit_rt", "__Host-authkit_rt", perIssuer, "__Host-" + perIssuer} {
			r, err := f.requestHeaders(t.Context(), "POST", "/token", "", map[string]string{"grant_type": "refresh_token"}, http.Header{"Cookie": {name + "=" + token}})
			noError(t, err)
			r.want(t, 401, "no_session")
			// The device cookies are the browser's, not the session's.
			for _, c := range (&http.Response{Header: r.header}).Cookies() {
				if strings.Contains(c.Name, "authkit_rt") || strings.Contains(c.Name, "authkit_tenant") {
					t.Fatalf("a refresh under %s set or expired the session cookie %s", name, c.Name)
				}
			}
		}
		tokensFrom(t, f.call(t, "POST", "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": token}), u.ID)
	})
	t.Run("AK-J31-C11_session_hint_cookie_tracks_refresh_session_lifecycle", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		origin := f.cfg.FrontendURL
		if origin == "" {
			origin = f.cfg.Issuer
		}
		hintName := "authkit_session"
		wantSecure := strings.HasPrefix(strings.ToLower(origin), "https://")
		if wantSecure {
			hintName = "__Host-authkit_session"
		}
		findCookie := func(h http.Header, name string) *http.Cookie {
			for _, c := range (&http.Response{Header: h}).Cookies() {
				if c.Name == name {
					return c
				}
			}
			return nil
		}
		// Login sets the non-HttpOnly session hint cookie alongside the HttpOnly refresh cookie.
		loginRes := f.call(t, "POST", "/password/login", "", map[string]string{"identifier": u.Email, "password": authtest.Password})
		tokens := tokensFrom(t, loginRes, u.ID)
		hint := findCookie(loginRes.header, hintName)
		if hint == nil || hint.Value != "1" || hint.HttpOnly || hint.Secure != wantSecure || hint.Path != "/" || hint.SameSite != http.SameSiteLaxMode || hint.MaxAge <= 0 {
			t.Fatalf("login did not set non-HttpOnly %s hint cookie: %+v", hintName, hint)
		}
		// Refresh keeps the non-HttpOnly session hint cookie fresh.
		refreshRes := f.call(t, "POST", "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken})
		refreshed := tokensFrom(t, refreshRes, u.ID)
		hintAfterRefresh := findCookie(refreshRes.header, hintName)
		if hintAfterRefresh == nil || hintAfterRefresh.Value != "1" || hintAfterRefresh.HttpOnly || hintAfterRefresh.Secure != wantSecure || hintAfterRefresh.MaxAge <= 0 {
			t.Fatalf("refresh did not keep %s hint cookie: %+v", hintName, hintAfterRefresh)
		}
		// Logout clears the session hint cookie alongside the refresh cookie.
		logoutRes := f.call(t, "DELETE", "/logout", refreshed.AccessToken, nil)
		logoutRes.want(t, http.StatusNoContent, "")
		cleared := findCookie(logoutRes.header, hintName)
		if cleared == nil || cleared.MaxAge >= 0 || cleared.HttpOnly {
			t.Fatalf("logout did not expire %s hint cookie: %+v", hintName, cleared)
		}
		// A stale session hint cookie without a refresh cookie is expired on 401 no_session.
		staleRes, err := f.requestHeaders(t.Context(), "POST", "/token", "", map[string]string{"grant_type": "refresh_token"}, http.Header{"Cookie": {hintName + "=1"}})
		noError(t, err)
		staleRes.want(t, http.StatusUnauthorized, "no_session")
		expiredStale := findCookie(staleRes.header, hintName)
		if expiredStale == nil || expiredStale.MaxAge >= 0 || expiredStale.HttpOnly {
			t.Fatalf("stale %s hint cookie was not expired on no_session: %+v", hintName, expiredStale)
		}
	})
	t.Run("AK-J31-C08_every_answer_is_no_store_but_public_metadata", func(t *testing.T) {
		f := fullSurfaceFixture(t)
		public := map[string]string{
			"GET " + iam.JWKSPath:                        "public, max-age=300, must-revalidate",
			"GET " + f.auth.APIBase() + "/capabilities":  "public, max-age=300",
			"GET " + iam.OpenIDConfigurationPath:         "public, max-age=300",
			"GET " + iam.AuthorizationServerMetadataPath: "public, max-age=300",
		}
		// Redirects are answers too; following them would leave the deployment.
		client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		param := regexp.MustCompile(`\{[a-z_]+\}`)
		checked := 0
		for _, route := range f.auth.Routes() {
			if route.Method == http.MethodHead {
				continue
			}
			path := param.ReplaceAllString(strings.ReplaceAll(route.Path, "{provider}", "unconfigured"), iam.NewTenantID().String())
			body := "{}"
			if route.Method == http.MethodGet || route.Method == http.MethodDelete || route.Method == http.MethodOptions {
				body = ""
			}
			r := wire(t, client, route.Method, f.server.URL+path, "", "application/json", body, nil)
			want := "no-store"
			if policy, ok := public[route.Method+" "+route.Path]; ok {
				r.want(t, http.StatusOK, "")
				want = policy
				delete(public, route.Method+" "+route.Path)
			}
			if got := r.header.Get("Cache-Control"); got != want {
				t.Errorf("%s %s answered %d with Cache-Control %q, want %q", route.Method, path, r.status, got, want)
			}
			checked++
		}
		if len(public) != 0 || checked < 100 {
			t.Fatalf("checked %d routes; public metadata not mounted: %v", checked, public)
		}
		f.call(t, "GET", "/no-such-route", "", nil).want(t, http.StatusNotFound, "")
		if got := f.call(t, "GET", "/no-such-route", "", nil).header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("unmatched API path answered Cache-Control %q", got)
		}
		// The answer that shows an API key's secret once.
		group, owner, _ := f.ownedGroup(t)
		r := f.call(t, "POST", "/groups/"+group.ID+"/api-keys", f.signIn(t, owner).AccessToken, map[string]string{"name": "shown once", "role": f.reader.String()})
		r.want(t, http.StatusCreated, "")
		if got := r.header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("API key secret answered Cache-Control %q", got)
		}
	})
	t.Run("AK-J31-C09_one_client_address_posture_and_it_decides", func(t *testing.T) {
		f := newFixture(t)
		hostIP := func(r *http.Request) string { return r.Header.Get("X-Host-Client") }
		for name, edit := range map[string]func(*authkit.HTTPConfig, *authkit.Deps){
			"direct_and_proxies":    func(h *authkit.HTTPConfig, _ *authkit.Deps) { h.TrustedProxies = []string{"127.0.0.0/8"} },
			"direct_and_cloudflare": func(h *authkit.HTTPConfig, _ *authkit.Deps) { h.CloudflareProxies = []string{"173.245.48.0/20"} },
			"direct_and_host":       func(_ *authkit.HTTPConfig, d *authkit.Deps) { d.ClientIP = hostIP },
			"proxies_and_host": func(h *authkit.HTTPConfig, d *authkit.Deps) {
				h.DirectPeerIP, h.TrustedProxies, d.ClientIP = false, []string{"127.0.0.0/8"}, hostIP
			},
		} {
			t.Run(name, func(t *testing.T) {
				h, cfg, deps := *f.cfg.HTTP, f.cfg, f.deps
				edit(&h, &deps)
				cfg.HTTP = &h
				startRefused(t, cfg, deps, "client-IP posture")
			})
		}
		// The posture alone picks the address a budget is kept for.
		limited := authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) {
				tn.RateLimits["capabilities_read"] = config.RateLimit{Limit: 1, Window: time.Hour}
			})
		})
		for _, posture := range []struct {
			name    string
			header  string
			options []authtest.Option
			// distinct reports whether two header values get two budgets.
			distinct bool
		}{
			{"direct_peer", "X-Forwarded-For", nil, false},
			{"trusted_proxies", "X-Forwarded-For", []authtest.Option{authtest.WithConfig(func(c *authkit.Config) {
				c.HTTP.DirectPeerIP, c.HTTP.TrustedProxies = false, []string{"127.0.0.0/8", "::1/128"}
			})}, true},
			{"host_client_ip", "X-Host-Client", []authtest.Option{authtest.WithConfig(func(c *authkit.Config) { c.HTTP.DirectPeerIP = false }),
				authtest.WithDeps(func(d *authkit.Deps) { d.ClientIP = hostIP })}, true},
		} {
			t.Run(posture.name, func(t *testing.T) {
				g := newFixture(t, append([]authtest.Option{limited}, posture.options...)...)
				get := func(address string) response {
					r, err := g.requestHeaders(t.Context(), "GET", "/capabilities", "", nil, http.Header{posture.header: {address}})
					noError(t, err)
					return r
				}
				get("198.51.100.1").want(t, http.StatusOK, "")
				second := get("198.51.100.2")
				if posture.distinct {
					second.want(t, http.StatusOK, "")
					get("198.51.100.1").want(t, http.StatusTooManyRequests, "rate_limited")
				} else {
					second.want(t, http.StatusTooManyRequests, "rate_limited")
				}
			})
		}
	})
}

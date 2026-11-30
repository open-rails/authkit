package critical_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/redis/go-redis/v9"
)

// nonceKey is where a server nonce is kept in Redis, its issue time the
// value: the expiry and issue time the cases age.
const nonceKey = "authkit:dpop-nonce:"

// clockSkews are a client clock ten minutes fast and ten minutes slow.
var clockSkews = map[string]time.Duration{"fast": 10 * time.Minute, "slow": -10 * time.Minute}

// nonceChallenge is the server nonce r, a refusal for want of one, carries:
// RFC 9449 §9's 401 with WWW-Authenticate (a resource, AuthKit's own API),
// or §8's 400 use_dpop_nonce (a token endpoint).
func nonceChallenge(t *testing.T, r response) string {
	t.Helper()
	nonce := r.header.Get("DPoP-Nonce")
	switch {
	case nonce == "":
		t.Fatalf("no DPoP-Nonce in %d %s", r.status, r.body)
	case r.status == http.StatusUnauthorized:
		if !strings.Contains(r.header.Get("WWW-Authenticate"), `DPoP error="use_dpop_nonce"`) {
			t.Fatalf("401 without the use_dpop_nonce challenge: %q %s", r.header.Get("WWW-Authenticate"), r.body)
		}
	case r.status == http.StatusBadRequest:
		var answer oauthAnswer
		decode(t, r.body, &answer)
		if answer.Error != "use_dpop_nonce" {
			t.Fatalf("400 %s, want use_dpop_nonce", r.body)
		}
	default:
		t.Fatalf("HTTP %d is no nonce challenge: %s", r.status, r.body)
	}
	return nonce
}

// Serial: the Redis cases share keys across fixtures.
func TestCriticalServerNonces(t *testing.T) {
	t.Run("AK-J14-C09_a_client_clock_ten_minutes_off_signs_in_refreshes_and_calls_resources_with_a_server_nonce", func(t *testing.T) {
		f := newFixture(t)
		_, resource := proofServer(t, f, nil, nil)
		api := origin(f.cfg.Issuer) + f.auth.APIBase()
		for name, skew := range clockSkews {
			t.Run(name, func(t *testing.T) {
				key, u := newFixtureKey(t), f.user(t)
				native := func(method, path, token, nonce string, body any) response {
					t.Helper()
					r, err := f.requestHeaders(t.Context(), method, path, token, body, http.Header{"DPoP": {key.ProofAt(t, time.Now().Add(skew), method, api+path, token, nonce)}})
					noError(t, err)
					return r
				}
				login := map[string]string{"identifier": u.Email, "password": u.Password}
				nonce := nonceChallenge(t, native("POST", "/password/login", "", "", login))
				tokens := tokensFrom(t, native("POST", "/password/login", "", nonce, login), u.ID)
				// The nonce stays current: the refresh and AuthKit's own API
				// take it at once.
				next := tokensFrom(t, native("POST", "/token", "", nonce, map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken}), u.ID)
				native("PATCH", "/me", next.AccessToken, nonce, map[string]string{"preferred_language": "en"}).want(t, http.StatusOK, "")
				// A resource of another origin has given this client no nonce.
				target := proofOrigin + "/protected"
				resourceNonce := nonceChallenge(t, proofCall(t, resource, "GET", "/protected", next.AccessToken, key.ProofAt(t, time.Now().Add(skew), "GET", target, next.AccessToken, ""), ""))
				proofCall(t, resource, "GET", "/protected", next.AccessToken, key.ProofAt(t, time.Now().Add(skew), "GET", target, next.AccessToken, resourceNonce), "").want(t, http.StatusNoContent, "")
			})
		}
	})
	t.Run("AK-J14-C10_a_proof_judged_by_its_nonce_is_spent_once_across_replicas", func(t *testing.T) {
		rdb := realRedis(t)
		f, key, u, tokens := proofFixture(t, rdb)
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		at := time.Now().Add(-10 * time.Minute)
		target := proofOrigin + "/protected"
		nonce := nonceChallenge(t, proofCall(t, a, "GET", "/protected", tokens.AccessToken, key.ProofAt(t, at, "GET", target, tokens.AccessToken, ""), ""))
		proof := key.ProofAt(t, at, "GET", target, tokens.AccessToken, nonce)
		proofCall(t, a, "GET", "/protected", tokens.AccessToken, proof, "").want(t, http.StatusNoContent, "")
		for name, s := range map[string]*httptest.Server{"the same replica": a, "another replica": b} {
			if r := proofCall(t, s, "GET", "/protected", tokens.AccessToken, proof, ""); r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), "invalid_dpop_proof") {
				t.Errorf("%s accepted a replayed proof whose nonce is current: %d %s", name, r.status, r.body)
			}
		}
		// A sign-in proof is spent the same way.
		login := map[string]string{"identifier": u.Email, "password": u.Password}
		signIn := http.Header{"DPoP": {key.ProofAt(t, at, "POST", origin(f.cfg.Issuer)+f.auth.APIBase()+"/password/login", "", nonce)}}
		r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "", login, signIn)
		noError(t, err)
		tokensFrom(t, r, u.ID)
		r, err = f.requestHeaders(t.Context(), "POST", "/password/login", "", login, signIn)
		noError(t, err)
		r.want(t, http.StatusUnauthorized, "sender_proof_required")
	})
	t.Run("AK-J14-C11_an_expired_nonce_is_answered_with_a_fresh_one", func(t *testing.T) {
		rdb := realRedis(t)
		f, key, _, tokens := proofFixture(t, rdb)
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		fast := time.Now().Add(10 * time.Minute)
		call := func(s *httptest.Server, at time.Time, nonce string) response {
			t.Helper()
			return proofCall(t, s, "GET", "/protected", tokens.AccessToken, key.ProofAt(t, at, "GET", proofOrigin+"/protected", tokens.AccessToken, nonce), "")
		}
		nonce := nonceChallenge(t, call(a, fast, ""))
		// Every replica honors it.
		call(b, fast, nonce).want(t, http.StatusNoContent, "")
		// Its lifetime runs out.
		noError(t, rdb.PExpire(t.Context(), nonceKey+nonce, time.Millisecond).Err())
		eventually(t, "the nonce expires", func() bool {
			n, err := rdb.Exists(t.Context(), nonceKey+nonce).Result()
			return err == nil && n == 0
		})
		// Whatever the proof's clock, the expired nonce is refused with a
		// fresh one, which every replica honors.
		for name, at := range map[string]time.Time{"wrong clock": fast, "right clock": time.Now()} {
			fresh := nonceChallenge(t, call(a, at, nonce))
			if fresh == nonce {
				t.Fatalf("%s: the expired nonce was handed out again", name)
			}
			call(b, at, fresh).want(t, http.StatusNoContent, "")
		}
	})
	t.Run("AK-J14-C12_a_nonce_past_half_its_lifetime_is_replaced_in_the_answer", func(t *testing.T) {
		rdb := realRedis(t)
		f, key, u, tokens := proofFixture(t, rdb)
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		slow := time.Now().Add(-10 * time.Minute)
		call := func(s *httptest.Server, nonce string) response {
			t.Helper()
			return proofCall(t, s, "GET", "/protected", tokens.AccessToken, key.ProofAt(t, slow, "GET", proofOrigin+"/protected", tokens.AccessToken, nonce), "")
		}
		age := func(nonce string) {
			t.Helper()
			noError(t, rdb.Set(t.Context(), nonceKey+nonce, time.Now().Add(-3*time.Minute).Unix(), redis.KeepTTL).Err())
		}
		nonce := nonceChallenge(t, call(b, ""))
		if r := call(a, nonce); r.status != http.StatusNoContent || r.header.Get("DPoP-Nonce") != "" {
			t.Fatalf("a fresh nonce was answered %d with DPoP-Nonce %q", r.status, r.header.Get("DPoP-Nonce"))
		}
		age(nonce)
		r := call(a, nonce)
		r.want(t, http.StatusNoContent, "")
		next := r.header.Get("DPoP-Nonce")
		if next == "" || next == nonce {
			t.Fatalf("a nonce past half its lifetime was not replaced: %q", next)
		}
		call(b, next).want(t, http.StatusNoContent, "")
		// AuthKit's own answers replace it too: a refresh.
		age(next)
		refresh := http.Header{"DPoP": {key.ProofAt(t, slow, "POST", origin(f.cfg.Issuer)+f.auth.APIBase()+"/token", "", next)}}
		r, err := f.requestHeaders(t.Context(), "POST", "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *tokens.RefreshToken}, refresh)
		noError(t, err)
		tokensFrom(t, r, u.ID)
		if got := r.header.Get("DPoP-Nonce"); got == "" || got == next {
			t.Fatalf("the refresh did not replace a nonce past half its lifetime: %q", got)
		}
	})
	t.Run("AK-J14-C13_the_token_endpoint_and_userinfo_judge_a_wrong_clock_by_a_server_nonce", func(t *testing.T) {
		const redirect = "https://spa.example/callback"
		as := authtest.NewAuthorizationServer(t, authtest.WithConfig(func(c *authkit.Config) {
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "spa", RedirectURIs: []string{redirect},
				GrantTypes: []authkit.OAuthGrantType{authkit.GrantAuthorizationCode, authkit.GrantRefreshToken}}}
		}))
		u := authtest.NewUser(t, as.Client)
		for name, skew := range clockSkews {
			t.Run(name, func(t *testing.T) {
				key := authtest.NewDPoPKey(t)
				tokens := as.Authorize(t, u, authtest.CodeFlow{ClientID: "spa", RedirectURI: redirect, Scopes: []string{"openid"}, DPoP: key})
				send := func(method, path, token, nonce string, form url.Values) response {
					t.Helper()
					var body io.Reader
					if form != nil {
						body = strings.NewReader(form.Encode())
					}
					req, err := http.NewRequestWithContext(t.Context(), method, as.URL+path, body)
					noError(t, err)
					if form != nil {
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					}
					if token != "" {
						req.Header.Set("Authorization", "DPoP "+token)
					}
					req.Header.Set("DPoP", key.ProofAt(t, time.Now().Add(skew), method, as.URL+path, token, nonce))
					res, err := as.HTTPClient().Do(req)
					noError(t, err)
					defer res.Body.Close()
					data, err := io.ReadAll(res.Body)
					noError(t, err)
					return response{status: res.StatusCode, header: res.Header, body: data}
				}
				// RFC 9449 §8: the token endpoint's challenge is an OAuth error.
				refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {"spa"}}
				nonce := nonceChallenge(t, send("POST", iam.OAuthTokenPath, "", "", refresh))
				r := send("POST", iam.OAuthTokenPath, "", nonce, refresh)
				r.want(t, http.StatusOK, "")
				var next oauthAnswer
				decode(t, r.body, &next)
				if next.AccessToken == "" || next.TokenType != "DPoP" {
					t.Fatalf("refresh answered %s", r.body)
				}
				// §9: userinfo is a resource.
				userNonce := nonceChallenge(t, send("GET", iam.OAuthUserInfoPath, next.AccessToken, "", nil))
				send("GET", iam.OAuthUserInfoPath, next.AccessToken, userNonce, nil).want(t, http.StatusOK, "")
			})
		}
	})
}

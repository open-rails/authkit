package critical_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/internal/keyfile"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
)

// signingKey is a key the test holds: its kid, the JWS alg keys.json binds
// it to, and its private half.
type signingKey struct {
	kid, alg string
	private  crypto.Signer
}

func newSigningKey(t *testing.T, kid, alg string) signingKey {
	t.Helper()
	var key crypto.Signer
	var err error
	switch alg {
	case "RS256", "PS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "EdDSA":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("no test key for %s", alg)
	}
	noError(t, err)
	return signingKey{kid: kid, alg: alg, private: key}
}

func (k signingKey) privatePEM(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	noError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func (k signingKey) publicPEM(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.private.Public())
	noError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// sign signs a JWT with k's private key under alg, which need not be the
// one k is bound to; header names k's kid unless it names another.
func (k signingKey) sign(t *testing.T, alg string, header, claims map[string]any) string {
	t.Helper()
	header = maps.Clone(header)
	header["alg"] = alg
	if _, ok := header["kid"]; !ok {
		header["kid"] = k.kid
	}
	input := encodeJWT(t, header, claims)
	if alg == "EdDSA" {
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.private.(ed25519.PrivateKey), []byte(input)))
	}
	if strings.HasPrefix(alg, "ML-DSA-") {
		// Pure ML-DSA with the empty context (RFC 9964).
		sig, err := k.private.Sign(nil, []byte(input), &mldsa.Options{})
		noError(t, err)
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	hash := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[alg[2:]]
	h := hash.New()
	h.Write([]byte(input))
	digest := h.Sum(nil)
	var sig []byte
	var err error
	switch alg[:2] {
	case "RS":
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.private.(*rsa.PrivateKey), hash, digest)
	case "PS":
		sig, err = rsa.SignPSS(rand.Reader, k.private.(*rsa.PrivateKey), hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES":
		key := k.private.(*ecdsa.PrivateKey)
		der, signErr := ecdsa.SignASN1(rand.Reader, key, digest)
		noError(t, signErr)
		var rs struct{ R, S *big.Int }
		_, err = asn1.Unmarshal(der, &rs)
		size := (key.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*size)
		rs.R.FillBytes(sig[:size])
		rs.S.FillBytes(sig[size:])
	default:
		t.Fatalf("cannot sign %s", alg)
	}
	noError(t, err)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// writeSigningKeys writes dir's keys.json: signing keys in order, the first
// the default, then verify-only keys. A signing key of its type's default
// algorithm (RS256, ES256, EdDSA, an ML-DSA key's parameter set) names none;
// a verify-only key always names its own.
func writeSigningKeys(t *testing.T, dir string, signing, verifyOnly []signingKey) {
	t.Helper()
	entry := func(k signingKey, member, pemText string) map[string]any {
		e := map[string]any{"kid": k.kid, member: pemText}
		if k.alg == "PS256" || k.alg == "ES384" || member == "public_key_pem" {
			e["alg"] = k.alg
		}
		return e
	}
	doc := map[string][]map[string]any{"signing_keys": {}, "verify_keys": {}}
	for _, k := range signing {
		doc["signing_keys"] = append(doc["signing_keys"], entry(k, "private_key_pem", k.privatePEM(t)))
	}
	for _, k := range verifyOnly {
		doc["verify_keys"] = append(doc["verify_keys"], entry(k, "public_key_pem", k.publicPEM(t)))
	}
	data, err := json.Marshal(doc)
	noError(t, err)
	writeKeyFile(t, dir, "keys.json", data, 0o600)
}

// algorithmFixture serves an AuthKit signing with dir's keys.json, through
// keys.Watch, at an issuer of its own: as.URL.
func algorithmFixture(t *testing.T, dir string, options ...authtest.Option) (*fixture, *authtest.AuthorizationServer) {
	t.Helper()
	return issuerFixture(t, watchKeys(t, dir), options...)
}

// issuerFixture serves an AuthKit signing with src at an issuer of its own.
func issuerFixture(t *testing.T, src keys.Source, options ...authtest.Option) (*fixture, *authtest.AuthorizationServer) {
	t.Helper()
	var selected atomic.Pointer[http.Handler]
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := selected.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(front.Close)
	f := newFixture(t, append([]authtest.Option{
		authtest.WithConfig(func(c *authkit.Config) { c.Issuer = front.URL }),
		authtest.WithDeps(func(d *authkit.Deps) { d.KeySource = src }),
	}, options...)...)
	h := f.auth.Handler()
	selected.Store(&h)
	return f, authtest.Attach(t, f.auth, front)
}

func (k signingKey) signer(t *testing.T) keys.Signer {
	t.Helper()
	s, err := keys.SignerFromKey(k.kid, k.alg, k.private)
	noError(t, err)
	return s
}

// switchableKeys is a key source a test replaces whole, as a host's own
// source (a KMS) may change under AuthKit.
type switchableKeys struct{ cur atomic.Pointer[keys.Static] }

func (s *switchableKeys) set(signers ...keys.Signer)            { s.cur.Store(&keys.Static{Signing: signers}) }
func (s *switchableKeys) Signers() []keys.Signer                { return s.cur.Load().Signers() }
func (s *switchableKeys) VerifyKeys() map[string]keys.PublicKey { return s.cur.Load().VerifyKeys() }

// publishedKey is one JWKS member, as a verifier reads it.
type publishedKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Pub string `json:"pub"`
}

// akpPub is an ML-DSA key's public key as an AKP JWK's pub (RFC 9964).
func akpPub(k signingKey) string {
	return base64.RawURLEncoding.EncodeToString(k.private.Public().(*mldsa.PublicKey).Bytes())
}

// serveJSON answers every request with v.
func serveJSON(v any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func publishedKeys(t *testing.T, as *authtest.AuthorizationServer) map[string]publishedKey {
	t.Helper()
	r := oauthGet(t, as, iam.JWKSPath, "")
	r.want(t, http.StatusOK, "")
	var set struct {
		Keys []publishedKey `json:"keys"`
	}
	decode(t, r.body, &set)
	out := map[string]publishedKey{}
	for _, k := range set.Keys {
		out[k.Kid] = k
	}
	return out
}

// signedBy reports whether a JWT's header names k's kid and alg.
func signedBy(t *testing.T, token string, k signingKey) bool {
	t.Helper()
	h, _ := jwtParts(t, token)
	return h["kid"] == k.kid && h["alg"] == k.alg
}

// TestCriticalSigningAlgorithms covers algorithm-agile signing: several
// signing keys, one per algorithm; each token's algorithm as its recipient
// registered it; and one strict verification path.
func TestCriticalSigningAlgorithms(t *testing.T) {
	t.Parallel()
	const secret = "a confidential client's secret of at least 32 bytes"
	const redirect = "https://client.example/callback"
	const api, apiEd = "https://api.example", "https://ed.api.example"
	rs, es := newSigningKey(t, "rs-2026-12", "RS256"), newSigningKey(t, "es-2026-12", "ES256")
	ed, ps := newSigningKey(t, "ed-2026-12", "EdDSA"), newSigningKey(t, "ps-2026-12", "PS256")
	retired := newSigningKey(t, "es384-2026-06", "ES384")
	dir := t.TempDir()
	writeSigningKeys(t, dir, []signingKey{es, rs, ed, ps}, []signingKey{retired})
	var merchant iam.Persona
	f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
		merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
		c.AuthorizationServer.Resources = []authkit.ResourceServerConfig{
			{ID: api, Scopes: []string{"orders:read"}},
			{ID: apiEd, Scopes: []string{"orders:read"}, AccessTokenSigningAlg: "EdDSA"},
		}
		c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{
			{ID: "web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect}},
			{ID: "es-web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect}, IDTokenSignedResponseAlg: "ES256"},
			{ID: "service", SecretSHA256: authtest.ClientSecretSHA256(secret), Resources: []string{api, apiEd},
				GrantTypes: []authkit.OAuthGrantType{authkit.GrantClientCredentials}},
		}
	}))

	t.Run("AK-J55-C01_keys_json_holds_one_signing_key_per_algorithm_and_the_first_signs_AuthKits_own_tokens", func(t *testing.T) {
		published := publishedKeys(t, as)
		want := map[string]publishedKey{
			rs.kid:      {Kty: "RSA", Use: "sig", Kid: rs.kid, Alg: "RS256"},
			es.kid:      {Kty: "EC", Use: "sig", Kid: es.kid, Alg: "ES256", Crv: "P-256"},
			ed.kid:      {Kty: "OKP", Use: "sig", Kid: ed.kid, Alg: "EdDSA", Crv: "Ed25519"},
			ps.kid:      {Kty: "RSA", Use: "sig", Kid: ps.kid, Alg: "PS256"},
			retired.kid: {Kty: "EC", Use: "sig", Kid: retired.kid, Alg: "ES384", Crv: "P-384"},
		}
		if !maps.Equal(published, want) {
			t.Fatalf("JWKS publishes %+v, want every signing key and the verify-only one with its alg: %+v", published, want)
		}
		var metadata struct {
			IDTokenAlgs []string `json:"id_token_signing_alg_values_supported"`
		}
		r := oauthGet(t, as, iam.OpenIDConfigurationPath, "")
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &metadata)
		signing := []string{es.alg, rs.alg, ed.alg, ps.alg}
		slices.Sort(signing)
		slices.Sort(metadata.IDTokenAlgs)
		if !slices.Equal(metadata.IDTokenAlgs, signing) {
			t.Fatalf("discovery lists %v, want the signing keys' algorithms alone", metadata.IDTokenAlgs)
		}

		u := f.user(t)
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
		noError(t, err)
		if !signedBy(t, minted.Value, es) {
			t.Fatalf("AuthKit's access token is not signed by the first key: %v", minted.Value)
		}
		_, err = verifyToken(t, f.auth, minted.Value)
		noError(t, err)

		v := verify.NewVerifier(verify.WithHTTPClient(as.HTTPClient()))
		defer v.Close()
		noError(t, v.AddIssuer(as.URL, []string{api, apiEd}, verify.IssuerOptions{JWKSURI: as.URL + iam.JWKSPath}))
		for resource, want := range map[string]signingKey{api: es, apiEd: ed} {
			tokens := as.ClientCredentials(t, "service", secret, resource, []string{"orders:read"}, nil)
			if !signedBy(t, tokens.AccessToken, want) {
				t.Errorf("%s's access token is not signed %s by %s", resource, want.alg, want.kid)
			}
			if _, err := v.Verify(t.Context(), tokens.AccessToken); err != nil {
				t.Errorf("%s's access token does not verify from the JWKS: %v", resource, err)
			}
		}
	})

	t.Run("AK-J55-C02_a_client_gets_ID_tokens_in_the_algorithm_it_registered_RS256_by_default_and_one_no_key_signs_is_refused", func(t *testing.T) {
		u := f.user(t)
		for client, want := range map[string]signingKey{"web": rs, "es-web": es} {
			tokens := as.Authorize(t, u, authtest.CodeFlow{ClientID: client, ClientSecret: secret, RedirectURI: redirect, Scopes: []string{"openid"}})
			if !signedBy(t, tokens.IDToken, want) {
				t.Errorf("%s's ID token is not signed %s by %s", client, want.alg, want.kid)
			}
			if !signedBy(t, tokens.AccessToken, es) {
				t.Errorf("%s's userinfo access token is not signed by the first key", client)
			}
			if _, err := f.auth.VerifyIDToken(t.Context(), tokens.IDToken); err != nil {
				t.Errorf("%s's ID token does not verify: %v", client, err)
			}
		}

		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)
		register := func(alg string) (iam.OAuthClientCreated, error) {
			return f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), iam.GroupByID(g.ID), iam.NewOAuthClient{ClientName: "Shop",
				RedirectURIs: []string{redirect}, TokenEndpointAuthMethod: iam.OAuthClientSecretBasic, Scope: "openid", IDTokenSignedResponseAlg: alg})
		}
		session := authtest.SignIn(t, f.auth, u)
		for alg, want := range map[string]signingKey{"": rs, "ES256": es, "EdDSA": ed} {
			c, err := register(alg)
			noError(t, err)
			if registered := c.IDTokenSignedResponseAlg; alg == "" && registered != nil || alg != "" && (registered == nil || *registered != alg) {
				t.Errorf("a client registered for %q reads as registered for %v", alg, registered)
			}
			tokens := as.AuthorizeAs(t, session, authtest.CodeFlow{ClientID: c.ClientID, ClientSecret: *c.ClientSecret, RedirectURI: redirect,
				Scopes: []string{"openid"}, Consent: true, DPoP: authtest.NewDPoPKey(t)})
			if !signedBy(t, tokens.IDToken, want) {
				t.Errorf("a group client registered for %q got an ID token not signed %s by %s", alg, want.alg, want.kid)
			}
		}
		// ES384 only verifies; RS512 has no key; HS256 and none are never signed.
		for _, alg := range []string{"ES384", "RS512", "HS256", "none"} {
			_, err := register(alg)
			if e, ok := iam.AsError(err); !ok || e.Code() != "invalid_oauth_client" {
				t.Errorf("a client registered for %s = %v, want invalid_oauth_client", alg, err)
			}
		}

		for name, edit := range map[string]func(*authkit.Config){
			"client": func(c *authkit.Config) { c.AuthorizationServer.Clients[0].IDTokenSignedResponseAlg = "ES384" },
			"resource": func(c *authkit.Config) {
				c.AuthorizationServer.Resources[0].AccessTokenSigningAlg = "ES384"
			},
		} {
			cfg := f.cfg
			cfg.AuthorizationServer.Clients = slices.Clone(cfg.AuthorizationServer.Clients)
			cfg.AuthorizationServer.Resources = slices.Clone(cfg.AuthorizationServer.Resources)
			edit(&cfg)
			t.Run(name, func(t *testing.T) { startRefused(t, cfg, f.deps, "ES384") })
		}
	})

	t.Run("AK-J55-C03_each_key_verifies_its_own_algorithm_alone_and_alg_none_is_refused", func(t *testing.T) {
		u := f.user(t)
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
		noError(t, err)
		_, claims := jwtParts(t, minted.Value)
		header := map[string]any{"typ": "access+jwt"}
		for _, k := range []signingKey{rs, es, ed, ps, retired} {
			if _, err := verifyToken(t, f.auth, k.sign(t, k.alg, header, claims)); err != nil {
				t.Errorf("%s's own %s token does not verify: %v", k.kid, k.alg, err)
			}
		}
		other := func(k signingKey) map[string]any { return map[string]any{"typ": "access+jwt", "kid": k.kid} }
		for name, token := range map[string]string{
			"RS256 key, PS256 signature":                rs.sign(t, "PS256", header, claims),
			"RS256 key, RS512 signature":                rs.sign(t, "RS512", header, claims),
			"PS256 key, RS256 signature":                ps.sign(t, "RS256", header, claims),
			"P-256 key, ES384":                          es.sign(t, "ES384", header, claims),
			"Ed25519 signature under the RSA key's kid": ed.sign(t, "EdDSA", other(rs), claims),
			"RSA signature under the Ed25519 key's kid": rs.sign(t, "RS256", other(ed), claims),
			"P-384 signature under the P-256 key's kid": retired.sign(t, "ES384", other(es), claims),
			"a critical header it does not understand":  rs.sign(t, "RS256", map[string]any{"typ": "access+jwt", "crit": []string{"x-test"}, "x-test": true}, claims),
			"none":             encodeJWT(t, map[string]any{"alg": "none", "kid": rs.kid, "typ": "access+jwt"}, claims) + ".",
			"none, upper case": encodeJWT(t, map[string]any{"alg": "NONE", "kid": rs.kid, "typ": "access+jwt"}, claims) + ".",
			"HS256 keyed with the RSA key's public PEM": hmacJWT(t, []byte(rs.publicPEM(t)), map[string]any{"alg": "HS256", "kid": rs.kid, "typ": "access+jwt"}, claims),
		} {
			_, err := verifyToken(t, f.auth, token)
			if e, ok := iam.AsError(err); !ok || e.Code() != "invalid_token" {
				t.Errorf("%s = %v, want invalid_token", name, err)
			}
		}
	})

	t.Run("AK-J55-C04_a_key_removed_from_signing_stops_signing_within_the_reload_window_and_verifies_while_kept_verify_only", func(t *testing.T) {
		first, second := newSigningKey(t, "first", "RS256"), newSigningKey(t, "second", "ES256")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{first, second}, nil)
		f, as := algorithmFixture(t, dir)
		u := f.user(t)
		mint := func() string {
			minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
			noError(t, err)
			return minted.Value
		}
		before := mint()
		if !signedBy(t, before, first) {
			t.Fatal("the first key does not sign")
		}

		writeSigningKeys(t, dir, []signingKey{second}, []signingKey{first})
		var last time.Time
		eventually(t, "the second key signing once the first is verify-only", func() bool {
			if time.Since(last) < 250*time.Millisecond {
				return false
			}
			last = time.Now()
			return signedBy(t, mint(), second)
		})
		if _, ok := publishedKeys(t, as)[first.kid]; !ok {
			t.Error("JWKS dropped a verify-only key")
		}
		if _, err := verifyToken(t, f.auth, before); err != nil {
			t.Errorf("a token signed before the key became verify-only does not verify: %v", err)
		}

		writeSigningKeys(t, dir, []signingKey{second}, nil)
		eventually(t, "JWKS dropping the removed key", func() bool {
			if time.Since(last) < 250*time.Millisecond {
				return false
			}
			last = time.Now()
			_, ok := publishedKeys(t, as)[first.kid]
			return !ok
		})
		_, err := verifyToken(t, f.auth, before)
		expectTokenError(t, err, "invalid_token")
	})

	t.Run("AK-J55-C05_an_ML_DSA_65_key_signs_AuthKits_tokens_and_JWKS_publishes_it_as_an_AKP_key", func(t *testing.T) {
		pq, rs := newSigningKey(t, "mldsa65-2026-12", "ML-DSA-65"), newSigningKey(t, "rs-2026-12", "RS256")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{pq, rs}, nil)
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			c.AuthorizationServer.Resources = []authkit.ResourceServerConfig{{ID: api, Scopes: []string{"orders:read"}}}
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{
				{ID: "pq-web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect}, IDTokenSignedResponseAlg: "ML-DSA-65"},
				{ID: "service", SecretSHA256: authtest.ClientSecretSHA256(secret), Resources: []string{api},
					GrantTypes: []authkit.OAuthGrantType{authkit.GrantClientCredentials}},
			}
		}))
		r := oauthGet(t, as, iam.JWKSPath, "")
		r.want(t, http.StatusOK, "")
		var set struct {
			Keys []map[string]any `json:"keys"`
		}
		decode(t, r.body, &set)
		var akp map[string]any
		for _, k := range set.Keys {
			if k["kid"] == pq.kid {
				akp = k
			}
		}
		if akp["kty"] != "AKP" || akp["alg"] != "ML-DSA-65" || akp["use"] != "sig" || akp["pub"] != akpPub(pq) {
			t.Fatalf("JWKS publishes the ML-DSA-65 key as %v, want an AKP key with its alg and pub", akp)
		}
		for _, private := range []string{"priv", "d", "seed"} {
			if _, ok := akp[private]; ok {
				t.Fatalf("JWKS published private member %q", private)
			}
		}

		u := f.user(t)
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
		noError(t, err)
		if !signedBy(t, minted.Value, pq) {
			t.Fatal("AuthKit's access token is not signed ML-DSA-65 by the first key")
		}
		_, err = verifyToken(t, f.auth, minted.Value)
		noError(t, err)
		v := verify.NewVerifier(verify.WithHTTPClient(as.HTTPClient()))
		defer v.Close()
		noError(t, v.AddIssuer(as.URL, []string{api}, verify.IssuerOptions{JWKSURI: as.URL + iam.JWKSPath}))
		resource := as.ClientCredentials(t, "service", secret, api, []string{"orders:read"}, nil)
		if !signedBy(t, resource.AccessToken, pq) {
			t.Error("the resource's access token is not signed ML-DSA-65")
		}
		if _, err := v.Verify(t.Context(), resource.AccessToken); err != nil {
			t.Errorf("an ML-DSA-65 access token does not verify from the JWKS: %v", err)
		}
		signedIn := as.Authorize(t, u, authtest.CodeFlow{ClientID: "pq-web", ClientSecret: secret, RedirectURI: redirect, Scopes: []string{"openid"}})
		if !signedBy(t, signedIn.IDToken, pq) {
			t.Error("a client registered for ML-DSA-65 got an ID token signed otherwise")
		}
		if _, err := f.auth.VerifyIDToken(t.Context(), signedIn.IDToken); err != nil {
			t.Errorf("an ML-DSA-65 ID token does not verify: %v", err)
		}
		t.Logf("ML-DSA-65 token sizes: access+jwt %d bytes, at+jwt %d, ID token %d", len(minted.Value), len(resource.AccessToken), len(signedIn.IDToken))
	})

	t.Run("AK-J55-C06_an_ML_DSA_signature_verifies_only_under_a_key_of_its_own_parameter_set", func(t *testing.T) {
		k44, k65, k87 := newSigningKey(t, "mldsa44", "ML-DSA-44"), newSigningKey(t, "mldsa65", "ML-DSA-65"), newSigningKey(t, "mldsa87", "ML-DSA-87")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{k65, k44}, []signingKey{k87})
		f, _ := algorithmFixture(t, dir)
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), f.user(t).ID, iam.AccessTokenOptions{})
		noError(t, err)
		_, claims := jwtParts(t, minted.Value)
		header := map[string]any{"typ": "access+jwt"}
		for _, k := range []signingKey{k44, k65, k87} {
			if _, err := verifyToken(t, f.auth, k.sign(t, k.alg, header, claims)); err != nil {
				t.Errorf("%s's own %s token does not verify: %v", k.kid, k.alg, err)
			}
		}
		other := func(k signingKey) map[string]any { return map[string]any{"typ": "access+jwt", "kid": k.kid} }
		altered := maps.Clone(claims)
		altered["sub"] = "someone else"
		spliced := strings.Split(k65.sign(t, "ML-DSA-65", header, altered), ".")
		spliced[2] = strings.Split(k65.sign(t, "ML-DSA-65", header, claims), ".")[2]
		for name, token := range map[string]string{
			"ML-DSA-65 alg, signed by the ML-DSA-44 key":  k44.sign(t, "ML-DSA-65", header, claims),
			"ML-DSA-65 signature under the ML-DSA-44 key": k65.sign(t, "ML-DSA-65", other(k44), claims),
			"ML-DSA-44 signature under the ML-DSA-65 key": k44.sign(t, "ML-DSA-44", other(k65), claims),
			"ML-DSA-87 alg, signed by the ML-DSA-65 key":  k65.sign(t, "ML-DSA-87", header, claims),
			"ML-DSA-87 signature under the ML-DSA-65 key": k87.sign(t, "ML-DSA-87", other(k65), claims),
			"another payload's ML-DSA-65 signature":       strings.Join(spliced, "."),
		} {
			_, err := verifyToken(t, f.auth, token)
			if e, ok := iam.AsError(err); !ok || e.Code() != "invalid_token" {
				t.Errorf("%s = %v, want invalid_token", name, err)
			}
		}
	})

	t.Run("AK-J55-C07_moving_an_ML_DSA_65_key_first_switches_new_tokens_within_the_reload_window_and_earlier_ones_still_verify", func(t *testing.T) {
		es, pq := newSigningKey(t, "es-first", "ES256"), newSigningKey(t, "pq-second", "ML-DSA-65")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{es, pq}, nil)
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect}}}
		}))
		u := f.user(t)
		mint := func() string {
			minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
			noError(t, err)
			return minted.Value
		}
		signIn := func() string {
			return as.Authorize(t, u, authtest.CodeFlow{ClientID: "web", ClientSecret: secret, RedirectURI: redirect, Scopes: []string{"openid"}}).IDToken
		}
		before, idBefore := mint(), signIn()
		// Without an RS256 key, a client naming no algorithm follows the first key.
		if !signedBy(t, before, es) || !signedBy(t, idBefore, es) {
			t.Fatal("the ES256 key, first, does not sign")
		}

		writeSigningKeys(t, dir, []signingKey{pq, es}, nil)
		var last time.Time
		eventually(t, "the ML-DSA-65 key signing once it is first", func() bool {
			if time.Since(last) < 250*time.Millisecond {
				return false
			}
			last = time.Now()
			return signedBy(t, mint(), pq)
		})
		if !signedBy(t, signIn(), pq) {
			t.Error("a client naming no algorithm did not follow the first key to ML-DSA-65")
		}
		if _, err := verifyToken(t, f.auth, before); err != nil {
			t.Errorf("an ES256 access token issued before the switch does not verify: %v", err)
		}
		if _, err := f.auth.VerifyIDToken(t.Context(), idBefore); err != nil {
			t.Errorf("an ES256 ID token issued before the switch does not verify: %v", err)
		}
	})

	t.Run("AK-J55-C08_remote_applications_and_private_key_jwt_clients_sign_with_ML_DSA_keys", func(t *testing.T) {
		const resource = "https://pq-resource.example"
		appKey, clientKey := newSigningKey(t, "app-key", "ML-DSA-65"), newSigningKey(t, "client-key", "ML-DSA-65")
		akp := func(k signingKey) map[string]any {
			return map[string]any{"keys": []map[string]any{{"kty": "AKP", "use": "sig", "alg": k.alg, "kid": k.kid, "pub": akpPub(k)}}}
		}
		mux := http.NewServeMux()
		issuer := httptest.NewServer(mux)
		t.Cleanup(issuer.Close)
		mux.HandleFunc("GET /.well-known/oauth-authorization-server", serveJSON(map[string]string{"issuer": issuer.URL, "jwks_uri": issuer.URL + "/jwks"}))
		mux.HandleFunc("GET /jwks", serveJSON(akp(appKey)))
		mux.HandleFunc("GET /client-jwks", serveJSON(akp(clientKey)))
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{newSigningKey(t, "own", "ML-DSA-65")}, nil)
		var merchant iam.Persona
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
			c.Resource = authkit.ResourceConfig{ID: resource}
			c.RemoteApplications = []authkit.RemoteApplicationConfig{{Issuer: issuer.URL}}
		}))
		now := time.Now()
		token := appKey.sign(t, "ML-DSA-65", map[string]any{"typ": "at+jwt"}, map[string]any{"iss": issuer.URL, "sub": "customer", "aud": resource,
			"client_id": "pq-ui", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "pq-remote-token"})
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, resource+"/data", nil)
		noError(t, err)
		authorize(t, r, token)
		if _, err := f.auth.Authenticator().Authenticate(r); err != nil {
			t.Errorf("a remote application's ML-DSA-65 token from its AKP JWKS = %v", err)
		}

		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)
		c, err := f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), iam.GroupByID(g.ID), iam.NewOAuthClient{ClientName: "PQ Shop",
			RedirectURIs: []string{redirect}, TokenEndpointAuthMethod: iam.OAuthClientPrivateKeyJWT, JWKSURI: issuer.URL + "/client-jwks", Scope: "openid"})
		noError(t, err)
		session := authtest.SignIn(t, f.auth, f.user(t))
		key, verifier := authtest.NewDPoPKey(t), randomText(t)
		flow := authtest.CodeFlow{ClientID: c.ClientID, RedirectURI: redirect, Scopes: []string{"openid"}, DPoP: key}
		callback, err := url.Parse(as.ApproveConsent(t, session.AccessToken, as.BeginAuthorization(t, flow, verifier, randomText(t))))
		noError(t, err)
		assertion := clientKey.sign(t, "ML-DSA-65", map[string]any{"typ": "JWT"}, map[string]any{"iss": c.ClientID, "sub": c.ClientID,
			"aud": as.TokenEndpoint(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": randomText(t)})
		status, body := as.Token(t, authtest.TokenRequest{ClientID: c.ClientID, DPoP: key, Params: url.Values{
			"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "redirect_uri": {redirect}, "code_verifier": {verifier},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}})
		var answer oauthAnswer
		if err := json.Unmarshal(body, &answer); err != nil || status != http.StatusOK || answer.IDToken == "" {
			t.Fatalf("a private_key_jwt client's ML-DSA-65 assertion answered %d %s", status, body)
		}
	})

	t.Run("AK-J55-C09_a_group_client_read_and_written_back_keeps_following_the_default_algorithm", func(t *testing.T) {
		es, pq := newSigningKey(t, "es-default", "ES256"), newSigningKey(t, "pq-default", "ML-DSA-65")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{es, pq}, nil)
		var merchant iam.Persona
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
		}))
		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)
		ref := iam.GroupByID(g.ID)
		created, err := f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), ref, iam.NewOAuthClient{ClientName: "Shop",
			RedirectURIs: []string{redirect}, TokenEndpointAuthMethod: iam.OAuthClientSecretBasic, Scope: "openid"})
		noError(t, err)
		read, err := f.auth.OAuth().GetClient(t.Context(), ref, created.ClientID)
		noError(t, err)
		if read.IDTokenSignedResponseAlg != nil {
			t.Fatalf("a client following the default reads as registered for %q", *read.IDTokenSignedResponseAlg)
		}
		// Written back field for field, as a console saves its edit form.
		written, err := f.auth.OAuth().UpdateClient(t.Context(), iam.SystemIdentity(), ref, created.ClientID, iam.OAuthClientUpdate{
			ClientName: &read.ClientName, LogoURI: read.LogoURI, ClientURI: read.ClientURI, PolicyURI: read.PolicyURI, TOSURI: read.TOSURI,
			RedirectURIs: &read.RedirectURIs, PostLogoutRedirectURIs: &read.PostLogoutRedirectURIs, JWKSURI: read.JWKSURI, Scope: &read.Scope,
			BackchannelLogoutURI: read.BackchannelLogoutURI, IDTokenSignedResponseAlg: read.IDTokenSignedResponseAlg, Disabled: &read.Disabled,
		})
		noError(t, err)
		if written.IDTokenSignedResponseAlg != nil {
			t.Fatalf("writing the client back registered it for %q", *written.IDTokenSignedResponseAlg)
		}
		u := f.user(t)
		signIn := func() string {
			return as.AuthorizeAs(t, authtest.SignIn(t, f.auth, u), authtest.CodeFlow{ClientID: created.ClientID, ClientSecret: *created.ClientSecret,
				RedirectURI: redirect, Scopes: []string{"openid"}, Consent: true, DPoP: authtest.NewDPoPKey(t)}).IDToken
		}
		// No key has RS256, so the default is the first key's algorithm.
		if !signedBy(t, signIn(), es) {
			t.Fatal("a client following the default did not get the first key's ES256")
		}
		writeSigningKeys(t, dir, []signingKey{pq, es}, nil)
		var last time.Time
		eventually(t, "the ML-DSA-65 key signing once it is first", func() bool {
			if time.Since(last) < 250*time.Millisecond {
				return false
			}
			last = time.Now()
			minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
			noError(t, err)
			return signedBy(t, minted.Value, pq)
		})
		if !signedBy(t, signIn(), pq) {
			t.Error("a client written back did not follow the default to the new first key")
		}
	})

	t.Run("AK-J55-C10_keys_made_by_keygen_for_every_algorithm_load_from_keys_json_and_verify", func(t *testing.T) {
		var entries []keyfile.SigningEntry
		for _, alg := range jwa.Names() {
			e, err := keyfile.NewSigningEntry("keygen-"+alg, alg)
			noError(t, err)
			if e.KID != "keygen-"+alg || e.Alg != alg {
				t.Fatalf("keygen made %s %s for %s", e.KID, e.Alg, alg)
			}
			if block, _ := pem.Decode([]byte(e.PrivateKeyPEM)); block == nil || block.Type != "PRIVATE KEY" {
				t.Fatalf("%s: the private key is not PKCS #8 PEM", alg)
			}
			entries = append(entries, e)
		}
		dir := t.TempDir()
		data, err := json.Marshal(map[string]any{"signing_keys": entries})
		noError(t, err)
		writeKeyFile(t, dir, "keys.json", data, 0o600)
		f, _ := algorithmFixture(t, dir)
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), f.user(t).ID, iam.AccessTokenOptions{})
		noError(t, err)
		_, claims := jwtParts(t, minted.Value)
		for _, e := range entries {
			signer, err := keys.SignerFromPEM(e.KID, e.Alg, []byte(e.PrivateKeyPEM))
			noError(t, err)
			token := signJWT(t, signer, map[string]any{"alg": e.Alg, "kid": e.KID, "typ": "access+jwt"}, claims)
			if _, err := verifyToken(t, f.auth, token); err != nil {
				t.Errorf("a %s token by its keygen key does not verify: %v", e.Alg, err)
			}
		}
	})

	t.Run("AK-J55-C11_a_refresh_that_cannot_sign_refuses_without_rotating_and_its_token_refreshes_once_it_can", func(t *testing.T) {
		rs, es := newSigningKey(t, "rs-refresh", "RS256"), newSigningKey(t, "es-refresh", "ES256")
		src := &switchableKeys{}
		src.set(rs.signer(t), es.signer(t))
		f, as := issuerFixture(t, src, authtest.WithConfig(func(c *authkit.Config) {
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "web", SecretSHA256: authtest.ClientSecretSHA256(secret), RedirectURIs: []string{redirect},
				GrantTypes: []authkit.OAuthGrantType{authkit.GrantAuthorizationCode, authkit.GrantRefreshToken}, IDTokenSignedResponseAlg: "ES256"}}
		}))
		key := authtest.NewDPoPKey(t)
		tokens := as.Authorize(t, f.user(t), authtest.CodeFlow{ClientID: "web", ClientSecret: secret, RedirectURI: redirect, Scopes: []string{"openid"}, DPoP: key})
		refresh := func() (int, oauthAnswer) {
			status, body := as.Token(t, authtest.TokenRequest{ClientID: "web", ClientSecret: secret, DPoP: key,
				Params: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}}})
			var answer oauthAnswer
			_ = json.Unmarshal(body, &answer)
			return status, answer
		}
		src.set(rs.signer(t)) // the client's ES256 key is gone
		if status, answer := refresh(); status == http.StatusOK || answer.AccessToken != "" {
			t.Fatalf("a refresh whose ID token no key signs answered %d", status)
		}
		src.set(rs.signer(t), es.signer(t))
		status, answer := refresh()
		if status != http.StatusOK || answer.RefreshToken == "" || !signedBy(t, answer.IDToken, es) {
			t.Fatalf("the refresh token did not refresh once its key was back: %d %+v", status, answer)
		}
	})

	t.Run("AK-J55-C12_a_back_channel_logout_is_signed_in_the_algorithm_its_client_has_when_it_is_sent", func(t *testing.T) {
		es, ed := newSigningKey(t, "es-logout", "ES256"), newSigningKey(t, "ed-logout", "EdDSA")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{es, ed}, nil)
		received := make(chan string, 4)
		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ParseForm() == nil {
				received <- r.PostForm.Get("logout_token")
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(receiver.Close)
		var merchant iam.Persona
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
		}))
		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)
		ref := iam.GroupByID(g.ID)
		c, err := f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), ref, iam.NewOAuthClient{ClientName: "Shop", RedirectURIs: []string{redirect},
			TokenEndpointAuthMethod: iam.OAuthClientSecretBasic, Scope: "openid", BackchannelLogoutURI: receiver.URL + "/logout", IDTokenSignedResponseAlg: "ES256"})
		noError(t, err)
		u := f.user(t)
		as.AuthorizeAs(t, authtest.SignIn(t, f.auth, u), authtest.CodeFlow{ClientID: c.ClientID, ClientSecret: *c.ClientSecret, RedirectURI: redirect,
			Scopes: []string{"openid"}, Consent: true, DPoP: authtest.NewDPoPKey(t)})
		// The logout is queued while River is stopped; the client then moves to EdDSA.
		noError(t, f.auth.OAuth().RevokeConsent(t.Context(), u.ID, c.ClientID))
		eddsa := "EdDSA"
		_, err = f.auth.OAuth().UpdateClient(t.Context(), iam.SystemIdentity(), ref, c.ClientID, iam.OAuthClientUpdate{IDTokenSignedResponseAlg: &eddsa})
		noError(t, err)
		noError(t, f.auth.Start(t.Context()))
		select {
		case token := <-received:
			if !signedBy(t, token, ed) {
				h, _ := jwtParts(t, token)
				t.Fatalf("the logout token was signed %v, not in the client's EdDSA", h)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("no back-channel logout arrived")
		}
	})

	t.Run("AK-J55-C13_a_keys_json_reload_dropping_an_algorithm_a_recipient_names_is_refused_and_reported_by_a_probe", func(t *testing.T) {
		es, ed, rs := newSigningKey(t, "es-guard", "ES256"), newSigningKey(t, "ed-guard", "EdDSA"), newSigningKey(t, "rs-guard", "RS256")
		dir := t.TempDir()
		writeSigningKeys(t, dir, []signingKey{es, ed, rs}, nil)
		var merchant iam.Persona
		f, as := algorithmFixture(t, dir, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "es-web", SecretSHA256: authtest.ClientSecretSHA256(secret),
				RedirectURIs: []string{redirect}, IDTokenSignedResponseAlg: "ES256"}}
		}))
		noError(t, f.auth.Start(t.Context()))
		owner := iam.UserSubject(f.user(t).ID)
		g, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: merchant, Owner: &owner})
		noError(t, err)
		_, err = f.auth.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), iam.GroupByID(g.ID), iam.NewOAuthClient{ClientName: "Shop",
			RedirectURIs: []string{redirect}, TokenEndpointAuthMethod: iam.OAuthClientSecretBasic, Scope: "openid", IDTokenSignedResponseAlg: "EdDSA"})
		noError(t, err)
		probe := func() error {
			for _, p := range f.auth.Probes() {
				if p.Name == "authkit_signing_keys" {
					return p.Check(t.Context())
				}
			}
			t.Fatal("no authkit_signing_keys probe")
			return nil
		}
		noError(t, probe())
		u := f.user(t)
		mintedBy := func(k signingKey) bool {
			minted, err := f.auth.Sessions().MintAccessToken(t.Context(), u.ID, iam.AccessTokenOptions{})
			noError(t, err)
			return signedBy(t, minted.Value, k)
		}
		var last time.Time
		every := func(ready func() bool) func() bool {
			return func() bool {
				if time.Since(last) < 250*time.Millisecond {
					return false
				}
				last = time.Now()
				return ready()
			}
		}
		for _, drop := range []struct {
			keys []signingKey
			alg  string
			kept signingKey
		}{{[]signingKey{ed, rs}, "ES256", es}, {[]signingKey{es, rs}, "EdDSA", ed}} {
			writeSigningKeys(t, dir, drop.keys, nil)
			eventually(t, "a probe reporting the reload refused for "+drop.alg, every(func() bool {
				err := probe()
				return err != nil && strings.Contains(err.Error(), drop.alg)
			}))
			if _, ok := publishedKeys(t, as)[drop.kept.kid]; !ok {
				t.Errorf("a refused reload dropped %s from JWKS", drop.kept.kid)
			}
			if !mintedBy(es) {
				t.Error("a refused reload changed the first key")
			}
			if err := f.auth.Ready(t.Context()); err != nil {
				t.Errorf("a refused reload made the deployment unready: %v", err)
			}
		}
		writeSigningKeys(t, dir, []signingKey{rs, es, ed}, nil)
		eventually(t, "a reload keeping every named algorithm taking effect", every(func() bool { return mintedBy(rs) }))
		noError(t, probe())
	})

	t.Run("AK-J55-C14_an_RSA_verify_only_key_names_its_algorithm", func(t *testing.T) {
		pss, es := newSigningKey(t, "ps-retired", "PS256"), newSigningKey(t, "es-now", "ES256")
		dir := t.TempDir()
		// An RSA key may have signed any of RS* and PS*: without alg it is refused.
		data, err := json.Marshal(map[string]any{
			"signing_keys": []map[string]string{{"kid": es.kid, "private_key_pem": es.privatePEM(t)}},
			"verify_keys":  []map[string]string{{"kid": pss.kid, "public_key_pem": pss.publicPEM(t)}},
		})
		noError(t, err)
		writeKeyFile(t, dir, "keys.json", data, 0o600)
		if src, err := keys.Watch(dir, nil); err == nil {
			src.Close()
			t.Fatal("an RSA verify-only key naming no alg was accepted")
		}
		writeSigningKeys(t, dir, []signingKey{es}, []signingKey{pss})
		f, as := algorithmFixture(t, dir)
		if k := publishedKeys(t, as)[pss.kid]; k.Alg != "PS256" {
			t.Errorf("JWKS publishes the retired PS256 key as %q", k.Alg)
		}
		minted, err := f.auth.Sessions().MintAccessToken(t.Context(), f.user(t).ID, iam.AccessTokenOptions{})
		noError(t, err)
		_, claims := jwtParts(t, minted.Value)
		header := map[string]any{"typ": "access+jwt"}
		if _, err := verifyToken(t, f.auth, pss.sign(t, "PS256", header, claims)); err != nil {
			t.Errorf("the retired PS256 key's token does not verify: %v", err)
		}
		_, err = verifyToken(t, f.auth, pss.sign(t, "RS256", header, claims))
		expectTokenError(t, err, "invalid_token")
	})
}

// hmacJWT is a JWT MACed with secret.
func hmacJWT(t *testing.T, secret []byte, header, claims map[string]any) string {
	t.Helper()
	input := encodeJWT(t, header, claims)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

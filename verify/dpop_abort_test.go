package verify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
)

func signBoundResourceToken(t *testing.T, signer keys.Signer, issuer, aud, jkt string) string {
	t.Helper()
	now := time.Now()
	tok, err := jose.Sign(t.Context(), signer, jose.ResourceAccessTokenType, map[string]any{
		"iss":       issuer,
		"sub":       "user-1",
		"aud":       aud,
		"client_id": "console",
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
		"jti":       "tok-" + iam.NewTenantID().String(),
		"cnf":       map[string]any{"jkt": jkt},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestVerifyRequestAbortedDPoPAndPublicHostsError(t *testing.T) {
	const (
		issuer    = "https://auth.example"
		publicURL = "https://api.example"
		altHost   = "merchant.example"
		path      = "/v1/merchant/psps"
	)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := keys.SignerFromKey("k1", "", priv)
	if err != nil {
		t.Fatal(err)
	}
	jwk := keys.PublicJWK(signer.Public(), signer.KID(), signer.Algorithm())
	dpopKey := authtest.NewDPoPKey(t)
	token := signBoundResourceToken(t, signer, issuer, publicURL, dpopKey.Thumbprint())

	t.Run("aborted request returns unavailable and immediate refetch succeeds", func(t *testing.T) {
		v := verify.NewVerifier(
			verify.WithDPoP(nil),
			verify.WithStoredDPoPNonces(),
			verify.WithPublicURL(publicURL),
		)
		if err := v.AddIssuer(issuer, []string{publicURL}, verify.IssuerOptions{
			Keys: []iam.RemoteApplicationKey{{KID: signer.KID(), JWK: &jwk}},
		}); err != nil {
			t.Fatal(err)
		}

		// Prime a server nonce via use_dpop_nonce challenge.
		req0 := httptest.NewRequest(http.MethodGet, publicURL+path, nil)
		req0.Header.Set("Authorization", "DPoP "+token)
		req0.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, publicURL+path, token, ""))
		_, err := v.VerifyRequest(req0)
		rec0 := httptest.NewRecorder()
		verify.DPoPChallenge(rec0, req0, err)
		nonce := rec0.Header().Get("DPoP-Nonce")
		if nonce == "" {
			t.Fatalf("expected DPoP-Nonce challenge, got err=%v headers=%v", err, rec0.Header())
		}

		// Aborted first request (canceled ctx) must fail as unavailable, NOT invalid_dpop_proof.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		req1 := httptest.NewRequest(http.MethodGet, publicURL+path, nil).WithContext(canceledCtx)
		req1.Header.Set("Authorization", "DPoP "+token)
		req1.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, publicURL+path, token, nonce))
		_, err = v.VerifyRequest(req1)
		if !errors.Is(err, verify.ErrSenderProofUnavailable) {
			t.Fatalf("aborted VerifyRequest err = %v, want ErrSenderProofUnavailable", err)
		}
		if refusal := auth.Refuse(req1, verify.Refusal(req1, err)); refusal.Status != http.StatusServiceUnavailable {
			t.Fatalf("aborted refusal status = %d, want 503", refusal.Status)
		}

		// Refetch right after with the current nonce and a fresh unique jti succeeds.
		proof2 := dpopKey.Proof(t, http.MethodGet, publicURL+path, token, nonce)
		req2 := httptest.NewRequest(http.MethodGet, publicURL+path, nil)
		req2.Header.Set("Authorization", "DPoP "+token)
		req2.Header.Set("DPoP", proof2)
		if _, err := v.VerifyRequest(req2); err != nil {
			t.Fatalf("refetch VerifyRequest failed: %v", err)
		}

		// Replaying proof2 is refused with 401 invalid_dpop_proof.
		reqReplay := httptest.NewRequest(http.MethodGet, publicURL+path, nil)
		reqReplay.Header.Set("Authorization", "DPoP "+token)
		reqReplay.Header.Set("DPoP", proof2)
		_, err = v.VerifyRequest(reqReplay)
		refusal := auth.Refuse(reqReplay, verify.Refusal(reqReplay, err))
		if refusal.Status != http.StatusUnauthorized || refusal.Header.Get("WWW-Authenticate") != `DPoP error="invalid_dpop_proof", algs="ML-DSA-65 ES256"` {
			t.Fatalf("replay refusal = %d %q, want 401 invalid_dpop_proof", refusal.Status, refusal.Header.Get("WWW-Authenticate"))
		}
	})

	t.Run("WithPublicHosts error fails as unavailable rather than invalid_dpop_proof", func(t *testing.T) {
		var hostCalls atomic.Int32
		var failHosts atomic.Bool
		v := verify.NewVerifier(
			verify.WithDPoP(nil),
			verify.WithPublicURL(publicURL),
			verify.WithPublicHosts(func(_ context.Context, host string) (bool, error) {
				hostCalls.Add(1)
				if failHosts.Load() {
					return false, errors.New("db pool busy")
				}
				return host == altHost, nil
			}),
		)
		if err := v.AddIssuer(issuer, []string{publicURL}, verify.IssuerOptions{
			Keys: []iam.RemoteApplicationKey{{KID: signer.KID(), JWK: &jwk}},
		}); err != nil {
			t.Fatal(err)
		}

		// Default host does not invoke WithPublicHosts.
		reqDefault := httptest.NewRequest(http.MethodGet, publicURL+path, nil)
		reqDefault.Host = "api.example"
		reqDefault.Header.Set("Authorization", "DPoP "+token)
		reqDefault.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, publicURL+path, token, ""))
		if _, err := v.VerifyRequest(reqDefault); err != nil {
			t.Fatalf("default host failed: %v", err)
		}
		if got := hostCalls.Load(); got != 0 {
			t.Fatalf("WithPublicHosts called %d times for default host, want 0", got)
		}

		// Alternate host when lookup errors must return ErrSenderProofUnavailable (503), not 401 invalid_dpop_proof.
		failHosts.Store(true)
		reqErr := httptest.NewRequest(http.MethodGet, "https://"+altHost+path, nil)
		reqErr.Host = altHost
		reqErr.Header.Set("Authorization", "DPoP "+token)
		reqErr.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, "https://"+altHost+path, token, ""))
		_, err := v.VerifyRequest(reqErr)
		if !errors.Is(err, verify.ErrSenderProofUnavailable) {
			t.Fatalf("host lookup error = %v, want ErrSenderProofUnavailable", err)
		}
		if refusal := auth.Refuse(reqErr, verify.Refusal(reqErr, err)); refusal.Status != http.StatusServiceUnavailable {
			t.Fatalf("host lookup refusal status = %d, want 503", refusal.Status)
		}

		// Alternate host succeeds once lookup recovers.
		failHosts.Store(false)
		reqOK := httptest.NewRequest(http.MethodGet, "https://"+altHost+path, nil)
		reqOK.Host = altHost
		reqOK.Header.Set("Authorization", "DPoP "+token)
		reqOK.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, "https://"+altHost+path, token, ""))
		if _, err := v.VerifyRequest(reqOK); err != nil {
			t.Fatalf("alternate host after recovery failed: %v", err)
		}

		// Untrusted host (ok=false, err=nil) is still refused as 401 invalid_dpop_proof.
		reqUntrusted := httptest.NewRequest(http.MethodGet, "https://evil.example"+path, nil)
		reqUntrusted.Host = "evil.example"
		reqUntrusted.Header.Set("Authorization", "DPoP "+token)
		reqUntrusted.Header.Set("DPoP", dpopKey.Proof(t, http.MethodGet, "https://evil.example"+path, token, ""))
		_, err = v.VerifyRequest(reqUntrusted)
		if !errors.Is(err, verify.ErrSenderProofRequired) {
			t.Fatalf("untrusted host err = %v, want ErrSenderProofRequired", err)
		}
	})
}

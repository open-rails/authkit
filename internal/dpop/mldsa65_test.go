package dpop

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/internal/jwa"
)

type mldsaTestKey struct {
	priv       *mldsa.PrivateKey
	pubB64     string
	thumbprint string
}

func newMLDSA65TestKey(t *testing.T) *mldsaTestKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	sum := sha256.Sum256([]byte(`{"alg":"ML-DSA-65","kty":"AKP","pub":"` + pubB64 + `"}`))
	return &mldsaTestKey{
		priv:       priv,
		pubB64:     pubB64,
		thumbprint: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func (k *mldsaTestKey) proof(t *testing.T, method, rawURL, token, nonce string) string {
	t.Helper()
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		t.Fatal(err)
	}
	hdr, err := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "ML-DSA-65",
		"jwk": map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": k.pubB64},
	})
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"jti": base64.RawURLEncoding.EncodeToString(jti[:]),
		"htm": method,
		"htu": rawURL,
		"iat": time.Now().Unix(),
	}
	if token != "" {
		ath := sha256.Sum256([]byte(token))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(ath[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	alg, ok := jwa.Lookup("ML-DSA-65")
	if !ok {
		t.Fatal("ML-DSA-65 missing")
	}
	sig, err := alg.Sign(k.priv, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyMLDSA65AndES256Proofs(t *testing.T) {
	const (
		target = "https://hub.example/oauth2/token"
		token  = "workload-access-token"
	)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	replays := NewReplays(nil, nil, log)

	pqKey := newMLDSA65TestKey(t)
	pqProof := pqKey.proof(t, http.MethodPost, target, token, "")
	if len(pqProof) <= 4<<10 {
		t.Fatalf("expected ML-DSA-65 DPoP proof > 4 KiB, got %d bytes", len(pqProof))
	}
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.Header.Set("DPoP", pqProof)
	got, err := Verify(req, Check{
		URL:         target,
		AccessToken: token,
		Thumbprint:  pqKey.thumbprint,
		Replay:      replays.Claim,
	})
	if err != nil {
		t.Fatalf("ML-DSA-65 DPoP Verify failed: %v", err)
	}
	if got.Thumbprint != pqKey.thumbprint {
		t.Fatalf("thumbprint = %q, want %q", got.Thumbprint, pqKey.thumbprint)
	}

	// Replay is refused.
	if _, err := Verify(req, Check{
		URL:         target,
		AccessToken: token,
		Thumbprint:  pqKey.thumbprint,
		Replay:      replays.Claim,
	}); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay err = %v, want ErrReplay", err)
	}

	// Browser ES256 DPoP proof continues to verify cleanly.
	esKey := newTestKey(t)
	esProof := esKey.proof(t, http.MethodPost, target, token, "", "")
	esReq := httptest.NewRequest(http.MethodPost, target, nil)
	esReq.Header.Set("DPoP", esProof)
	esGot, err := Verify(esReq, Check{
		URL:         target,
		AccessToken: token,
		Thumbprint:  esKey.thumbprint,
		Replay:      replays.Claim,
	})
	if err != nil {
		t.Fatalf("ES256 DPoP Verify failed: %v", err)
	}
	if esGot.Thumbprint != esKey.thumbprint {
		t.Fatalf("ES256 thumbprint = %q, want %q", esGot.Thumbprint, esKey.thumbprint)
	}

	// A valid, correctly signed proof is refused only once it exceeds 16 KiB.
	// This Check has no nonce source, so the padding nonce is not judged.
	for _, tc := range []struct {
		padding int
		want    error
	}{{4 << 10, nil}, {16 << 10, ErrInvalidProof}} {
		padded := pqKey.proof(t, http.MethodPost, target, "", strings.Repeat("a", tc.padding))
		if over := len(padded) > 16<<10; over != (tc.want != nil) {
			t.Fatalf("padded proof is %d bytes", len(padded))
		}
		paddedReq := httptest.NewRequest(http.MethodPost, target, nil)
		paddedReq.Header.Set("DPoP", padded)
		if _, err := Verify(paddedReq, Check{URL: target, Replay: replays.Claim}); !errors.Is(err, tc.want) {
			t.Fatalf("%d-byte proof err = %v, want %v", len(padded), err, tc.want)
		}
	}
}

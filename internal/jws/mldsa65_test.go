package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/open-rails/authkit/internal/jwa"
)

func signCompact(t *testing.T, header map[string]any, claims map[string]any, algName string, signer crypto.Signer) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	alg, ok := jwa.Lookup(algName)
	if !ok {
		t.Fatalf("missing alg %q", algName)
	}
	sig, err := alg.Sign(signer, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyEmbeddedMLDSA65(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if len(pubB64) != 2603 {
		t.Fatalf("expected 2603-char canonical pub, got %d", len(pubB64))
	}
	wantSum := sha256.Sum256([]byte(`{"alg":"ML-DSA-65","kty":"AKP","pub":"` + pubB64 + `"}`))
	wantJKT := base64.RawURLEncoding.EncodeToString(wantSum[:])

	claims := map[string]any{"sub": "workload-1", "jti": "1234567890abcdef"}
	token := signCompact(t, map[string]any{
		"alg": "ML-DSA-65",
		"typ": "dpop+jwt",
		"jwk": map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": pubB64},
	}, claims, "ML-DSA-65", priv)

	parsed, err := Parse(token)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	jkt, err := parsed.VerifyEmbeddedMLDSA65()
	if err != nil {
		t.Fatalf("VerifyEmbeddedMLDSA65 failed: %v", err)
	}
	if jkt != wantJKT {
		t.Fatalf("thumbprint = %q, want %q", jkt, wantJKT)
	}

	// Tampered signature fails.
	tampered := token[:len(token)-2] + "AA"
	if tampered == token {
		tampered = token[:len(token)-2] + "BB"
	}
	if p, err := Parse(tampered); err == nil {
		if _, err := p.VerifyEmbeddedMLDSA65(); err == nil {
			t.Fatal("tampered ML-DSA-65 signature verified")
		}
	}

	// Extra JWK member fails.
	extra := signCompact(t, map[string]any{
		"alg": "ML-DSA-65",
		"typ": "dpop+jwt",
		"jwk": map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": pubB64, "kid": "extra"},
	}, claims, "ML-DSA-65", priv)
	if p, err := Parse(extra); err != nil {
		t.Fatal(err)
	} else if _, err := p.VerifyEmbeddedMLDSA65(); err == nil {
		t.Fatal("embedded AKP JWK with extra member verified")
	}

	// Wrong kty fails.
	wrongKty := signCompact(t, map[string]any{
		"alg": "ML-DSA-65",
		"typ": "dpop+jwt",
		"jwk": map[string]any{"kty": "OKP", "alg": "ML-DSA-65", "pub": pubB64},
	}, claims, "ML-DSA-65", priv)
	if p, err := Parse(wrongKty); err != nil {
		t.Fatal(err)
	} else if _, err := p.VerifyEmbeddedMLDSA65(); err == nil {
		t.Fatal("embedded JWK with wrong kty verified")
	}

	// ES256 embedded JWK fails VerifyEmbeddedMLDSA65.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecBytes, _ := ecPriv.PublicKey.Bytes()
	esToken := signCompact(t, map[string]any{
		"alg": "ES256",
		"typ": "dpop+jwt",
		"jwk": map[string]any{
			"kty": "EC", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(ecBytes[1:33]),
			"y": base64.RawURLEncoding.EncodeToString(ecBytes[33:]),
		},
	}, claims, "ES256", ecPriv)
	if p, err := Parse(esToken); err != nil {
		t.Fatal(err)
	} else if _, err := p.VerifyEmbeddedMLDSA65(); err == nil {
		t.Fatal("ES256 token verified as ML-DSA-65")
	}

	// ML-DSA-44 key fails VerifyEmbeddedMLDSA65.
	priv44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	tok44 := signCompact(t, map[string]any{
		"alg": "ML-DSA-44",
		"typ": "dpop+jwt",
		"jwk": map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "pub": base64.RawURLEncoding.EncodeToString(priv44.PublicKey().Bytes())},
	}, claims, "ML-DSA-44", priv44)
	if p, err := Parse(tok44); err != nil {
		t.Fatal(err)
	} else if _, err := p.VerifyEmbeddedMLDSA65(); err == nil {
		t.Fatal("ML-DSA-44 token verified as ML-DSA-65")
	}
}

func TestVerifyMLDSA65(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"sub": "u1"}
	tok := signCompact(t, map[string]any{"alg": "ML-DSA-65", "typ": "authkit-capability+jwt", "kid": "k1"}, claims, "ML-DSA-65", priv)
	parsed, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.VerifyMLDSA65(priv.PublicKey()); err != nil {
		t.Fatalf("VerifyMLDSA65 failed: %v", err)
	}
	if err := parsed.VerifyMLDSA65(other.PublicKey()); err == nil {
		t.Fatal("wrong ML-DSA-65 key verified")
	}
	if err := parsed.VerifyMLDSA65(nil); err == nil {
		t.Fatal("nil key verified")
	}

	// Legacy EdDSA token is rejected by VerifyMLDSA65.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edTok := signCompact(t, map[string]any{"alg": "EdDSA", "typ": "authkit-capability+jwt", "kid": "k1"}, claims, "EdDSA", edPriv)
	if p, err := Parse(edTok); err != nil {
		t.Fatal(err)
	} else if err := p.VerifyMLDSA65(priv.PublicKey()); err == nil {
		t.Fatal("EdDSA token verified as ML-DSA-65")
	}
}

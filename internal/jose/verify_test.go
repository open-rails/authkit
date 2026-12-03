package jose_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/keys"
)

// Every algorithm signs and verifies through keys and jose, and a key
// verifies no algorithm but its own.
func TestEveryAlgorithmVerifiesOnlyUnderItsOwnKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	pq := func(p mldsa.Parameters) crypto.Signer {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	keyFor := map[string]crypto.Signer{
		"RS256": rsaKey, "RS384": rsaKey, "RS512": rsaKey, "PS256": rsaKey, "PS384": rsaKey, "PS512": rsaKey,
		"ES256": ec(elliptic.P256()), "ES384": ec(elliptic.P384()), "ES512": ec(elliptic.P521()), "EdDSA": edKey,
		"ML-DSA-44": pq(mldsa.MLDSA44()), "ML-DSA-65": pq(mldsa.MLDSA65()), "ML-DSA-87": pq(mldsa.MLDSA87()),
	}
	claims := map[string]any{"sub": "u", "n": 1.5}
	for _, alg := range jwa.Names() {
		signer, err := keys.SignerFromKey("k-"+alg, alg, keyFor[alg])
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		token, err := jose.Sign(t.Context(), signer, "access+jwt", claims)
		if err != nil {
			t.Fatalf("%s: sign: %v", alg, err)
		}
		bound := keys.PublicKey{Key: signer.Public(), Alg: alg}
		typ, got, err := jose.Verify(token, func(a, kid string, _ map[string]any) (keys.PublicKey, error) {
			if a != alg || kid != "k-"+alg {
				t.Errorf("%s: header alg %s kid %s", alg, a, kid)
			}
			return bound, nil
		})
		if err != nil || typ != "access+jwt" || got["sub"] != "u" || got["n"] != 1.5 {
			t.Fatalf("%s: verify = %v %q %v", alg, err, typ, got)
		}
		unbound := keys.PublicKey{Key: signer.Public()}
		if _, _, err := jose.Verify(token, func(string, string, map[string]any) (keys.PublicKey, error) { return unbound, nil }); err != nil {
			t.Fatalf("%s: an unbound key of its type refused it: %v", alg, err)
		}
		for _, other := range jwa.Names() {
			if other == alg {
				continue
			}
			if _, _, err := jose.Verify(token, func(string, string, map[string]any) (keys.PublicKey, error) {
				return keys.PublicKey{Key: signer.Public(), Alg: other}, nil
			}); !errors.Is(err, jose.ErrSignature) {
				t.Errorf("%s token under a key bound to %s = %v, want ErrSignature", alg, other, err)
			}
			if keyFor[other] == keyFor[alg] {
				continue // the RSA algorithms share one key here
			}
			if _, _, err := jose.Verify(token, func(string, string, map[string]any) (keys.PublicKey, error) {
				return keys.PublicKey{Key: keyFor[other].Public()}, nil
			}); !errors.Is(err, jose.ErrSignature) {
				t.Errorf("%s token under %s's key = %v, want ErrSignature", alg, other, err)
			}
		}
		parts := strings.Split(token, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sig[len(sig)/2] ^= 1
		tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
		if _, _, err := jose.Verify(tampered, func(string, string, map[string]any) (keys.PublicKey, error) { return bound, nil }); !errors.Is(err, jose.ErrSignature) {
			t.Errorf("%s: tampered signature = %v", alg, err)
		}
	}
}

func TestRefusedBeforeAnyKeyIsLookedUp(t *testing.T) {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	payload := enc(map[string]any{"sub": "u"})
	for name, token := range map[string]string{
		"none":          enc(map[string]any{"alg": "none"}) + "." + payload + ".",
		"NONE":          enc(map[string]any{"alg": "NONE"}) + "." + payload + ".",
		"HS256":         enc(map[string]any{"alg": "HS256"}) + "." + payload + ".c2ln",
		"crit":          enc(map[string]any{"alg": "RS256", "crit": []string{"x"}, "x": 1}) + "." + payload + ".c2ln",
		"numeric alg":   enc(map[string]any{"alg": 256}) + "." + payload + ".c2ln",
		"numeric kid":   enc(map[string]any{"alg": "RS256", "kid": 7}) + "." + payload + ".c2ln",
		"duplicate sub": enc(map[string]any{"alg": "RS256"}) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"a","sub":"b"}`)) + ".c2ln",
	} {
		_, _, err := jose.Verify(token, func(string, string, map[string]any) (keys.PublicKey, error) {
			t.Errorf("%s: a key was looked up", name)
			return keys.PublicKey{}, nil
		})
		if err == nil {
			t.Errorf("%s verified", name)
		}
	}
}

package keys_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/open-rails/authkit/keys"
)

type pemPair struct{ private, public string }

func pemOf(t *testing.T, key crypto.Signer) pemPair {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return pemPair{
		private: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		public:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
	}
}

func rsaPEM(t *testing.T) pemPair {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, key)
}

func ecPEM(t *testing.T) pemPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, key)
}

func edPEM(t *testing.T) pemPair {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, key)
}

func TestParseJSON(t *testing.T) {
	rs, rs2, es, ed := rsaPEM(t), rsaPEM(t), ecPEM(t), edPEM(t)
	signing := func(kid, alg string, p pemPair) map[string]string {
		return map[string]string{"kid": kid, "alg": alg, "private_key_pem": p.private}
	}
	verify := func(kid, alg string, p pemPair) map[string]string {
		return map[string]string{"kid": kid, "alg": alg, "public_key_pem": p.public}
	}
	cases := []struct {
		name   string
		doc    map[string]any
		refuse string
	}{
		{"several algorithms, defaults derived", map[string]any{"signing_keys": []any{signing("es", "", es), signing("rs", "", rs), signing("ed", "", ed), signing("ps", "PS256", rs2)}, "verify_keys": []any{verify("old", "RS256", rsaPEM(t)), verify("old-ec", "", ecPEM(t))}}, ""},
		{"an RSA verify-only key naming no alg", map[string]any{"signing_keys": []any{signing("a", "", es)}, "verify_keys": []any{verify("old", "", rs)}}, "names its alg"},
		{"no signing key", map[string]any{"verify_keys": []any{verify("old", "", rs)}}, "at least one signing key"},
		{"two keys for one algorithm", map[string]any{"signing_keys": []any{signing("a", "", rs), signing("b", "RS256", rs2)}}, "one key per algorithm"},
		{"one key under two algorithms", map[string]any{"signing_keys": []any{signing("a", "RS256", rs), signing("b", "PS256", rs)}}, "one algorithm"},
		{"a verify-only copy of a signing key", map[string]any{"signing_keys": []any{signing("a", "", rs)}, "verify_keys": []any{verify("b", "PS256", rs)}}, "one algorithm"},
		{"a kid used twice", map[string]any{"signing_keys": []any{signing("a", "", rs)}, "verify_keys": []any{verify("a", "", es)}}, "names two keys"},
		{"an algorithm the key cannot sign", map[string]any{"signing_keys": []any{signing("a", "ES256", rs)}}, "cannot sign ES256"},
		{"an unknown algorithm", map[string]any{"signing_keys": []any{signing("a", "HS256", rs)}}, "unsupported signing algorithm"},
		{"the single-key shape before v1.65", map[string]any{"active_key_id": "a", "active_private_key_pem": rs.private}, "AuthKit v1.65.0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data, err := json.Marshal(c.doc)
			if err != nil {
				t.Fatal(err)
			}
			ks, err := keys.ParseJSON(data)
			if c.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), c.refuse) {
					t.Fatalf("ParseJSON = %v, want a refusal naming %q", err, c.refuse)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if algs := keys.Algorithms(ks); !slices.Equal(algs, []string{"ES256", "RS256", "EdDSA", "PS256"}) {
				t.Fatalf("signing algorithms %v", algs)
			}
			if keys.SignerFor(ks, "").KID() != "es" || keys.SignerFor(ks, "PS256").KID() != "ps" || keys.SignerFor(ks, "RS512") != nil {
				t.Fatal("SignerFor picked the wrong key")
			}
			if old, ec := keys.VerificationKeys(ks)["old"], keys.VerificationKeys(ks)["old-ec"]; old.Alg != "RS256" || ec.Alg != "ES256" {
				t.Fatalf("verify-only keys bound to %q and %q, want RS256 as named and ES256 by default", old.Alg, ec.Alg)
			}
		})
	}
}

func TestReloadNeverSwapsDevelopmentKeysForProvisioned(t *testing.T) {
	dir := t.TempDir()
	write := func(kid string, development bool) {
		t.Helper()
		data, err := json.Marshal(map[string]any{"signing_keys": []any{map[string]string{"kid": kid, "private_key_pem": rsaPEM(t).private}}, "development": development})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "keys.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	first := func(src keys.Source) string { return keys.SignerFor(src, "").KID() }
	write("provisioned", false)
	src, err := keys.Watch(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if src.Development() {
		t.Fatal("unmarked keys.json reported as development")
	}
	write("development", true)
	if err := src.Reload(); err == nil || first(src) != "provisioned" || src.Development() {
		t.Fatalf("development keys replaced provisioned ones: %v", err)
	}

	write("development", true)
	dev, err := keys.Watch(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if !dev.Development() {
		t.Fatal("marked keys.json not reported as development")
	}
	write("provisioned", false)
	if err := dev.Reload(); err != nil || dev.Development() || first(dev) != "provisioned" {
		t.Fatalf("provisioned keys did not replace development ones: %v", err)
	}
}

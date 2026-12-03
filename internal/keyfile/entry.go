package keyfile

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/open-rails/authkit/internal/jwa"
)

// SigningEntry is one of keys.json's signing_keys.
type SigningEntry struct {
	KID           string `json:"kid"`
	Alg           string `json:"alg,omitempty"`
	PrivateKeyPEM string `json:"private_key_pem"`
}

// VerifyEntry is one of keys.json's verify_keys.
type VerifyEntry struct {
	KID          string `json:"kid"`
	Alg          string `json:"alg,omitempty"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// NewSigningEntry makes a new signing key for alg under kid, its private key
// PKCS #8 PEM: an ML-DSA key's 32-byte seed alone (RFC 9881's seed form).
func NewSigningEntry(kid, alg string) (SigningEntry, error) {
	if kid == "" || kid != strings.TrimSpace(kid) {
		return SigningEntry{}, fmt.Errorf("key id %q must be set, without surrounding whitespace", kid)
	}
	a, ok := jwa.Lookup(alg)
	if !ok {
		return SigningEntry{}, fmt.Errorf("unsupported signing algorithm %q (want one of %s)", alg, strings.Join(jwa.Names(), ", "))
	}
	key, err := a.GenerateKey()
	if err != nil {
		return SigningEntry{}, fmt.Errorf("generate %s key: %w", alg, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return SigningEntry{}, fmt.Errorf("encode %s key: %w", alg, err)
	}
	return SigningEntry{KID: kid, Alg: alg, PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}, nil
}

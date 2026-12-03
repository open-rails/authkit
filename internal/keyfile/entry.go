package keyfile

import "errors"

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

// NewSigningEntry makes a new signing key for alg under kid.
func NewSigningEntry(kid, alg string) (SigningEntry, error) {
	return SigningEntry{}, errors.New("not built yet")
}

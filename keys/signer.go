package keys

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/internal/keypolicy"
)

// Signer signs JWS signing input with one private key AuthKit never sees, so
// an HSM, KMS or Vault key implements it directly.
type Signer interface {
	// Algorithm is the JWS alg: RS256/384/512, PS256/384/512, ES256/384/512,
	// EdDSA or ML-DSA-44/65/87.
	Algorithm() string
	// KID is the key id stamped into the header and published in the JWKS.
	KID() string
	// Public is the verification key.
	Public() crypto.PublicKey
	// Sign returns the JWS signature over signingInput (the encoded header
	// and payload joined by "."): PKCS #1 v1.5 for RS*, PSS for PS*, the
	// fixed-width R||S pair for ES*, the raw signature for EdDSA, and pure
	// ML-DSA with the empty context for ML-DSA-* (signingInput itself, opts
	// *mldsa.Options).
	Sign(ctx context.Context, signingInput []byte) ([]byte, error)
}

// SignerFromKey wraps key, an in-process private key or any crypto.Signer (a
// KMS client), as a Signer for alg, which must take the key's type and
// parameters. alg "" is the key's default: RS256 for RSA, ES256, ES384 or
// ES512 by curve, EdDSA for Ed25519, an ML-DSA key's parameter set.
func SignerFromKey(kid, alg string, key crypto.Signer) (Signer, error) {
	if kid == "" || kid != strings.TrimSpace(kid) {
		return nil, errors.New("signer kid required without surrounding whitespace")
	}
	if key == nil {
		return nil, errors.New("nil private key")
	}
	pub := key.Public()
	if err := keypolicy.Validate(pub); err != nil {
		return nil, err
	}
	if alg == "" {
		alg = jwa.Default(pub)
	}
	a, ok := jwa.Lookup(alg)
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	if !a.Accepts(pub) {
		return nil, fmt.Errorf("a %T key cannot sign %s", pub, alg)
	}
	return &keySigner{kid: kid, alg: a, key: key, pub: pub}, nil
}

// SignerFromPEM builds a Signer for alg ("" the key's default, as
// SignerFromKey) from a PEM private key: PKCS #1 or PKCS #8 RSA, SEC 1 or
// PKCS #8 EC, or PKCS #8 Ed25519 or ML-DSA.
func SignerFromPEM(kid, alg string, pemBytes []byte) (Signer, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("failed to decode private key pem")
	}
	var key any
	var err error
	switch blk.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}
	return SignerFromKey(kid, alg, signer)
}

type keySigner struct {
	kid string
	alg jwa.Algorithm
	key crypto.Signer
	pub crypto.PublicKey
}

func (s *keySigner) Algorithm() string        { return s.alg.Name }
func (s *keySigner) KID() string              { return s.kid }
func (s *keySigner) Public() crypto.PublicKey { return s.pub }

func (s *keySigner) Sign(_ context.Context, signingInput []byte) ([]byte, error) {
	return s.alg.Sign(s.key, signingInput)
}

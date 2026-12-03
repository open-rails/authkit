// Package jwa is AuthKit's one table of JWS algorithms (RFC 7518 §3, RFC
// 8037 §3.1, RFC 9964): for each alg, the key type and parameters it takes,
// how it signs and how it verifies. Only asymmetric algorithms are listed, so none
// and HS* never sign or verify. A new algorithm is one more table entry.
package jwa

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// Algorithm is one JWS alg.
type Algorithm struct {
	Name    string
	accepts func(pub crypto.PublicKey) bool
	sign    func(key crypto.Signer, input []byte) ([]byte, error)
	verify  func(pub crypto.PublicKey, input, sig []byte) bool
	newKey  func() (crypto.Signer, error)
}

// rsaGenerateBits sizes the RSA keys GenerateKey makes (NIST SP 800-57's
// 128-bit level).
const rsaGenerateBits = 3072

var table = []Algorithm{
	rsaPKCS1("RS256", crypto.SHA256),
	rsaPKCS1("RS384", crypto.SHA384),
	rsaPKCS1("RS512", crypto.SHA512),
	rsaPSS("PS256", crypto.SHA256),
	rsaPSS("PS384", crypto.SHA384),
	rsaPSS("PS512", crypto.SHA512),
	ecdsaP("ES256", elliptic.P256(), crypto.SHA256),
	ecdsaP("ES384", elliptic.P384(), crypto.SHA384),
	ecdsaP("ES512", elliptic.P521(), crypto.SHA512),
	eddsa(),
	mldsaP("ML-DSA-44", mldsa.MLDSA44()),
	mldsaP("ML-DSA-65", mldsa.MLDSA65()),
	mldsaP("ML-DSA-87", mldsa.MLDSA87()),
}

// Lookup is the algorithm named name; alg values are case-sensitive (RFC
// 7515 §4.1.1).
func Lookup(name string) (Algorithm, bool) {
	for _, a := range table {
		if a.Name == name {
			return a, true
		}
	}
	return Algorithm{}, false
}

// Names lists every algorithm.
func Names() []string {
	out := make([]string, len(table))
	for i, a := range table {
		out[i] = a.Name
	}
	return out
}

// Default is the algorithm a key signs with when none is named: RS256 for
// RSA, ES256, ES384 or ES512 by curve, EdDSA for Ed25519, an ML-DSA key's
// own parameter set; "" for any other.
func Default(pub crypto.PublicKey) string {
	for _, name := range []string{"RS256", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		if a, _ := Lookup(name); a.accepts(pub) {
			return name
		}
	}
	return ""
}

// Accepts reports whether pub is a key of a's type and parameters.
func (a Algorithm) Accepts(pub crypto.PublicKey) bool { return a.accepts != nil && a.accepts(pub) }

// Sign signs input with key, which a must accept: PKCS #1 v1.5 or PSS for
// RSA, the fixed-width R||S pair for ECDSA, the raw signature for EdDSA.
func (a Algorithm) Sign(key crypto.Signer, input []byte) ([]byte, error) {
	if key == nil || !a.Accepts(key.Public()) {
		return nil, fmt.Errorf("jwa: %s cannot sign with a %T key", a.Name, publicOf(key))
	}
	return a.sign(key, input)
}

// GenerateKey makes a new private key for a: RSA of 3072 bits, the
// algorithm's curve, Ed25519, or the algorithm's ML-DSA parameter set.
func (a Algorithm) GenerateKey() (crypto.Signer, error) {
	if a.newKey == nil {
		return nil, fmt.Errorf("jwa: unknown algorithm %q", a.Name)
	}
	return a.newKey()
}

// Verify reports whether sig is a's signature over input by pub. A key of
// another type or parameters never verifies.
func (a Algorithm) Verify(pub crypto.PublicKey, input, sig []byte) bool {
	return a.Accepts(pub) && a.verify(pub, input, sig)
}

func publicOf(key crypto.Signer) crypto.PublicKey {
	if key == nil {
		return nil
	}
	return key.Public()
}

func digest(h crypto.Hash, input []byte) []byte {
	d := h.New()
	d.Write(input)
	return d.Sum(nil)
}

func isRSA(pub crypto.PublicKey) bool {
	k, ok := pub.(*rsa.PublicKey)
	return ok && k != nil
}

func newRSAKey() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, rsaGenerateBits) }

func rsaPKCS1(name string, h crypto.Hash) Algorithm {
	return Algorithm{
		Name:    name,
		accepts: isRSA,
		newKey:  newRSAKey,
		sign: func(key crypto.Signer, input []byte) ([]byte, error) {
			return key.Sign(rand.Reader, digest(h, input), h)
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), h, digest(h, input), sig) == nil
		},
	}
}

// rsaPSS uses MGF1 with the same hash and a salt as long as the hash (RFC
// 7518 §3.5), on signing and verifying.
func rsaPSS(name string, h crypto.Hash) Algorithm {
	return Algorithm{
		Name:    name,
		accepts: isRSA,
		newKey:  newRSAKey,
		sign: func(key crypto.Signer, input []byte) ([]byte, error) {
			return key.Sign(rand.Reader, digest(h, input), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			return rsa.VerifyPSS(pub.(*rsa.PublicKey), h, digest(h, input), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		},
	}
}

// ecdsaP signs on one curve only (RFC 7518 §3.4), as R||S each padded to the
// curve's size.
func ecdsaP(name string, curve elliptic.Curve, h crypto.Hash) Algorithm {
	size := (curve.Params().BitSize + 7) / 8
	return Algorithm{
		Name: name,
		accepts: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*ecdsa.PublicKey)
			return ok && k != nil && k.Curve == curve
		},
		newKey: func() (crypto.Signer, error) { return ecdsa.GenerateKey(curve, rand.Reader) },
		sign: func(key crypto.Signer, input []byte) ([]byte, error) {
			der, err := key.Sign(rand.Reader, digest(h, input), h)
			if err != nil {
				return nil, err
			}
			var rs struct{ R, S *big.Int }
			if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
				return nil, errors.New("jwa: malformed ECDSA signature")
			}
			out := make([]byte, 2*size)
			rs.R.FillBytes(out[:size])
			rs.S.FillBytes(out[size:])
			return out, nil
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			if len(sig) != 2*size {
				return false
			}
			r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
			return ecdsa.Verify(pub.(*ecdsa.PublicKey), digest(h, input), r, s)
		},
	}
}

// eddsa is Ed25519 alone (RFC 8037 §3.1).
func eddsa() Algorithm {
	return Algorithm{
		Name: "EdDSA",
		accepts: func(pub crypto.PublicKey) bool {
			k, ok := pub.(ed25519.PublicKey)
			return ok && len(k) == ed25519.PublicKeySize
		},
		newKey: func() (crypto.Signer, error) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			return key, err
		},
		sign: func(key crypto.Signer, input []byte) ([]byte, error) {
			return key.Sign(rand.Reader, input, crypto.Hash(0))
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			return ed25519.Verify(pub.(ed25519.PublicKey), input, sig)
		},
	}
}

// mldsaP is pure ML-DSA with the empty context (RFC 9964 §3, FIPS 204
// Algorithm 2), one parameter set per alg.
func mldsaP(name string, params mldsa.Parameters) Algorithm {
	return Algorithm{
		Name: name,
		accepts: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*mldsa.PublicKey)
			return ok && k != nil && k.Parameters() == params
		},
		newKey: func() (crypto.Signer, error) { return mldsa.GenerateKey(params) },
		sign: func(key crypto.Signer, input []byte) ([]byte, error) {
			return key.Sign(rand.Reader, input, &mldsa.Options{})
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			return mldsa.Verify(pub.(*mldsa.PublicKey), input, sig, nil) == nil
		},
	}
}

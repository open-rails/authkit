package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/internal/keypolicy"
)

// JWK is a JSON Web Key (RSA, EC, OKP or AKP).
type JWK = iam.JWK

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicJWK is pub as a signature JWK under kid, naming alg unless it is "".
func PublicJWK(pub crypto.PublicKey, kid, alg string) JWK {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return JWK{
			Kty: "RSA", Use: "sig", Kid: kid, Alg: alg,
			N: base64URLEncode(k.N),
			E: base64URLEncode(big.NewInt(int64(k.E))),
		}
	case *ecdsa.PublicKey:
		crv := k.Curve.Params().Name
		size := (k.Curve.Params().BitSize + 7) / 8
		// Go 1.26 deprecated direct big.Int X/Y access on ecdsa.PublicKey. Derive
		// the fixed-length JWK coordinates from the uncompressed SEC1 point
		// (0x04 || X || Y) via crypto/ecdh — the supported path for the NIST
		// curves (P-256/384/521) we sign with.
		var x, y string
		if ek, err := k.ECDH(); err == nil {
			if raw := ek.Bytes(); len(raw) == 1+2*size {
				x = base64.RawURLEncoding.EncodeToString(raw[1 : 1+size])
				y = base64.RawURLEncoding.EncodeToString(raw[1+size:])
			}
		}
		return JWK{Kty: "EC", Use: "sig", Kid: kid, Alg: alg, Crv: crv, X: x, Y: y}
	case ed25519.PublicKey:
		return JWK{
			Kty: "OKP", Use: "sig", Kid: kid, Alg: alg,
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(k),
		}
	case *mldsa.PublicKey:
		// An AKP key always names its alg (RFC 9964 §4).
		if alg == "" {
			alg = k.Parameters().String()
		}
		return JWK{Kty: "AKP", Use: "sig", Kid: kid, Alg: alg, Pub: base64.RawURLEncoding.EncodeToString(k.Bytes())}
	default:
		return JWK{Kid: kid, Alg: alg}
	}
}

// ParsePublicJWK parses a public signature JWK under AuthKit's key policy,
// like ParsePublicPEM, bound to its alg when it names one. A JWK for another
// use than "sig", or whose alg is not a JWS algorithm AuthKit verifies or
// does not take the key, is an error.
func ParsePublicJWK(j JWK) (PublicKey, error) {
	if use := strings.TrimSpace(j.Use); use != "" && use != "sig" {
		return PublicKey{}, fmt.Errorf("%w: use %q", errUnsupportedJWK, use)
	}
	pub, err := publicKey(j)
	if err != nil {
		return PublicKey{}, err
	}
	if j.Alg != "" {
		if a, ok := jwa.Lookup(j.Alg); !ok || !a.Accepts(pub) {
			return PublicKey{}, fmt.Errorf("%w: alg %q for a %s key", errUnsupportedJWK, j.Alg, j.Kty)
		}
	}
	return PublicKey{Key: pub, Alg: j.Alg}, nil
}

// publicKey parses one JWK under the key policy.
func publicKey(j JWK) (crypto.PublicKey, error) {
	switch strings.ToUpper(strings.TrimSpace(j.Kty)) {
	case "RSA":
		if j.N == "" || j.E == "" {
			return nil, errors.New("rsa_jwk_missing_n_or_e")
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(j.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
		if err != nil {
			return nil, err
		}
		eInt := new(big.Int).SetBytes(eBytes)
		if !eInt.IsInt64() {
			return nil, errors.New("bad_rsa_exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(eInt.Int64())}
		if err := keypolicy.Validate(pub); err != nil {
			return nil, err
		}
		return pub, nil
	case "EC":
		curve, err := curveForCRV(j.Crv)
		if err != nil {
			return nil, err
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(j.Y)
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(xBytes) > size || len(yBytes) > size {
			return nil, errors.New("invalid_ec_point")
		}
		point := make([]byte, 1+2*size)
		point[0] = 0x04
		copy(point[1+size-len(xBytes):1+size], xBytes)
		copy(point[1+2*size-len(yBytes):], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, fmt.Errorf("ec_point_not_on_curve: %w", err)
		}
		return pub, nil
	case "OKP":
		if strings.ToUpper(strings.TrimSpace(j.Crv)) != "ED25519" {
			return nil, fmt.Errorf("%w: %s", errUnsupportedJWK, j.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil {
			return nil, err
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("bad_ed25519_jwk_x")
		}
		return ed25519.PublicKey(xBytes), nil
	case "AKP":
		params, ok := mldsaParameters[j.Alg]
		if !ok {
			return nil, fmt.Errorf("%w: AKP alg %q", errUnsupportedJWK, j.Alg)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(j.Pub)
		if err != nil {
			return nil, err
		}
		pub, err := mldsa.NewPublicKey(params, raw)
		if err != nil {
			return nil, fmt.Errorf("bad_akp_pub: %w", err)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("%w: %s", errUnsupportedJWK, j.Kty)
	}
}

var errUnsupportedJWK = errors.New("unsupported_jwk")

// mldsaParameters are the AKP algs AuthKit takes (RFC 9964 §8.1.4).
var mldsaParameters = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(),
	"ML-DSA-65": mldsa.MLDSA65(),
	"ML-DSA-87": mldsa.MLDSA87(),
}

// ParseJWKS is a JWKS's usable keys by kid ("default" for a key without
// one), each bound to its alg as ParsePublicJWK. Malformed, weak, unsupported
// and non-signature keys are skipped; a set without a usable key is an error.
func ParseJWKS(ks JWKS) (map[string]PublicKey, error) {
	out := make(map[string]PublicKey)
	for _, j := range ks.Keys {
		pub, err := ParsePublicJWK(j)
		if err != nil {
			continue
		}
		kid := strings.TrimSpace(j.Kid)
		if kid == "" {
			kid = "default"
		}
		out[kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("jwks has no usable keys")
	}
	return out, nil
}

func curveForCRV(crv string) (elliptic.Curve, error) {
	switch strings.ToUpper(strings.TrimSpace(crv)) {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("%w: %s", errUnsupportedJWK, crv)
	}
}

func base64URLEncode(i *big.Int) string {
	b := i.Bytes()
	for len(b) > 0 && b[0] == 0x00 {
		b = b[1:]
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

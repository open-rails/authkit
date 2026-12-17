// Package jws parses compact JWS strictly, for every JWT AuthKit verifies:
// its own tokens, other issuers', and those clients sign with their own keys
// (DPoP proofs, jwt-bearer assertions, device-key capabilities). Duplicate
// members, non-objects, trailing JSON, non-string alg, kid or typ and any
// critical header (RFC 7515 §4.1.11: AuthKit understands no extension) are
// refused. A signature verifies only under an algorithm of jwa's table that
// takes the key's type and parameters, and the key's own algorithm when it
// is bound to one.
package jws

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/open-rails/authkit/internal/jwa"
)

// ErrInvalid is any malformed or unverified JWS.
var ErrInvalid = errors.New("invalid JWS")

// Parsed is a compact JWS split and decoded, not yet verified.
type Parsed struct {
	Header, Claims map[string]json.RawMessage
	signingInput   string
	signature      []byte
}

// Parse splits and decodes compact; nothing is verified.
func Parse(compact string) (Parsed, error) {
	parts := strings.Split(compact, ".")
	if compact == "" || len(parts) != 3 {
		return Parsed{}, ErrInvalid
	}
	header, err := decodeObject(parts[0])
	if err != nil {
		return Parsed{}, ErrInvalid
	}
	claims, err := decodeObject(parts[1])
	if err != nil {
		return Parsed{}, ErrInvalid
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !validHeader(header) {
		return Parsed{}, ErrInvalid
	}
	return Parsed{Header: header, Claims: claims, signingInput: parts[0] + "." + parts[1], signature: signature}, nil
}

// validHeader: alg a string, kid and typ strings when present, and no crit.
func validHeader(h map[string]json.RawMessage) bool {
	if _, crit := h["crit"]; crit || !isString(h["alg"]) {
		return false
	}
	for _, name := range []string{"kid", "typ"} {
		if raw, ok := h[name]; ok && !isString(raw) {
			return false
		}
	}
	return true
}

func isString(raw json.RawMessage) bool {
	var s string
	return raw != nil && json.Unmarshal(raw, &s) == nil
}

// Alg, Kid and Typ are the header's; "" when absent.
func (p Parsed) Alg() string { return String(p.Header["alg"]) }
func (p Parsed) Kid() string { return String(p.Header["kid"]) }
func (p Parsed) Typ() string { return String(p.Header["typ"]) }

// Verify checks the signature by key under the header's alg: one of jwa's
// algorithms that takes key's type and parameters, and keyAlg when key is
// bound to one ("" binds none).
func (p Parsed) Verify(key crypto.PublicKey, keyAlg string) error {
	alg := p.Alg()
	a, ok := jwa.Lookup(alg)
	if !ok || keyAlg != "" && keyAlg != alg || !a.Verify(key, []byte(p.signingInput), p.signature) {
		return ErrInvalid
	}
	return nil
}

// ClaimSet decodes the claims, numbers as float64.
func (p Parsed) ClaimSet() (map[string]any, error) {
	out := make(map[string]any, len(p.Claims))
	for name, raw := range p.Claims {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, ErrInvalid
		}
		out[name] = v
	}
	return out, nil
}

// VerifyEmbeddedES256 verifies an ES256 signature by the public P-256 key
// the header carries (jwk: exactly kty, crv, x and y), and returns the key's
// RFC 7638 thumbprint (unpadded base64url). It proves possession of that
// key, nothing else.
func (p Parsed) VerifyEmbeddedES256() (string, error) {
	if p.Alg() != "ES256" {
		return "", ErrInvalid
	}
	jwk, err := Object(p.Header["jwk"])
	if err != nil || len(jwk) != 4 || String(jwk["kty"]) != "EC" || String(jwk["crv"]) != "P-256" {
		return "", ErrInvalid
	}
	x, y := String(jwk["x"]), String(jwk["y"])
	xb, xe := base64.RawURLEncoding.Strict().DecodeString(x)
	yb, ye := base64.RawURLEncoding.Strict().DecodeString(y)
	if xe != nil || ye != nil || len(xb) != 32 || len(yb) != 32 {
		return "", ErrInvalid
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xb...), yb...))
	if err != nil || p.Verify(key, "ES256") != nil {
		return "", ErrInvalid
	}
	// RFC 7638: lexicographic member order and only required public members.
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// VerifyEmbeddedMLDSA65 verifies an ML-DSA-65 signature by the public AKP key
// the header carries (jwk: exactly kty "AKP", alg "ML-DSA-65" and canonical
// unpadded base64url pub of 1952 bytes), and returns the key's RFC 7638 /
// RFC 9964 thumbprint (unpadded base64url). It proves possession of that key,
// nothing else.
func (p Parsed) VerifyEmbeddedMLDSA65() (string, error) {
	if p.Alg() != "ML-DSA-65" {
		return "", ErrInvalid
	}
	jwk, err := Object(p.Header["jwk"])
	if err != nil || len(jwk) != 3 || String(jwk["kty"]) != "AKP" || String(jwk["alg"]) != "ML-DSA-65" {
		return "", ErrInvalid
	}
	pub := String(jwk["pub"])
	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(pub)
	if err != nil || len(pubBytes) != mldsa.MLDSA65PublicKeySize || base64.RawURLEncoding.EncodeToString(pubBytes) != pub {
		return "", ErrInvalid
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil || p.Verify(key, "ML-DSA-65") != nil {
		return "", ErrInvalid
	}
	// RFC 7638 / RFC 9964: lexicographic member order and only required public members.
	sum := sha256.Sum256([]byte(`{"alg":"ML-DSA-65","kty":"AKP","pub":"` + pub + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// VerifyMLDSA65 verifies an ML-DSA-65 signature by key.
func (p Parsed) VerifyMLDSA65(key *mldsa.PublicKey) error { return p.Verify(key, "ML-DSA-65") }

func decodeObject(encoded string) (map[string]json.RawMessage, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return Object(raw)
}

// Object decodes one JSON object, refusing duplicate members, any other
// value and trailing JSON.
func Object(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrInvalid
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, ErrInvalid
		}
		if _, dup := out[key]; dup {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, ErrInvalid
	}
	return out, nil
}

// String is raw's string value; "" for anything else.
func String(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

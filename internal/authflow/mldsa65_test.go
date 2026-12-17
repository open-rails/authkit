package authflow

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/open-rails/authkit/devicekey"
	"github.com/open-rails/authkit/internal/jwa"
)

func TestJWTBearerAndCapabilityMLDSA65Only(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	userID := uuid.NewString()
	deviceKeyID := uuid.NewString()
	const (
		clientID      = "tensord"
		tokenEndpoint = "https://hub.example/oauth2/token"
		resource      = "https://hub.example"
	)

	devKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wkKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wkPubB64 := base64.RawURLEncoding.EncodeToString(wkKey.PublicKey().Bytes())
	wkSum := sha256.Sum256([]byte(`{"alg":"ML-DSA-65","kty":"AKP","pub":"` + wkPubB64 + `"}`))
	wkJKT := base64.RawURLEncoding.EncodeToString(wkSum[:])

	// Build a large 64-operation capability (validates 32 KiB maxAssertionBytes).
	entries := make([]string, 64)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"type":"hub_read","commit":"c%04d","digest":"sha256:%s"}`, i, strings.Repeat("a", 32))
	}
	details := json.RawMessage("[" + strings.Join(entries, ",") + "]")

	capJWT, err := devicekey.SignCapability(devKey, deviceKeyID, devicekey.Capability{
		UserID:               userID,
		Audience:             resource,
		WorkloadThumbprint:   wkJKT,
		AuthorizationDetails: details,
		IssuedAt:             now,
		ExpiresAt:            now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SignCapability: %v", err)
	}

	verifiedCap, oerr := VerifyCapability(capJWT, deviceKeyID, devKey.PublicKey(), now)
	if oerr != nil {
		t.Fatalf("VerifyCapability failed: %v", oerr)
	}
	if verifiedCap.UserID != userID || verifiedCap.JKT != wkJKT || verifiedCap.Audience != resource {
		t.Fatalf("unexpected verified capability: %+v", verifiedCap)
	}

	// Sign an ML-DSA-65 jwt-bearer assertion carrying the 64-op capability.
	hdr, _ := json.Marshal(map[string]any{
		"alg": "ML-DSA-65",
		"typ": "JWT",
		"jwk": map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": wkPubB64},
	})
	payload, _ := json.Marshal(map[string]any{
		"iss":        clientID,
		"sub":        wkJKT,
		"aud":        tokenEndpoint,
		"iat":        now.Unix(),
		"exp":        now.Add(time.Minute).Unix(),
		"jti":        "0123456789abcdef",
		"capability": capJWT,
	})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mldsaAlg, _ := jwa.Lookup("ML-DSA-65")
	sig, err := mldsaAlg.Sign(wkKey, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	assertion := input + "." + base64.RawURLEncoding.EncodeToString(sig)
	if len(assertion) <= 16<<10 {
		t.Fatalf("expected large ML-DSA-65 assertion > 16 KiB, got %d bytes", len(assertion))
	}

	parsedAssertion, oerr := ParseJWTBearerAssertion(assertion, clientID, tokenEndpoint, now)
	if oerr != nil {
		t.Fatalf("ParseJWTBearerAssertion failed: %v", oerr)
	}
	if parsedAssertion.JKT != wkJKT || parsedAssertion.Capability != capJWT {
		t.Fatalf("unexpected parsed assertion: %+v", parsedAssertion)
	}

	// Legacy ES256 jwt-bearer assertion must be rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecRaw, _ := ecKey.PublicKey.Bytes()
	esHdr, _ := json.Marshal(map[string]any{
		"alg": "ES256",
		"typ": "JWT",
		"jwk": map[string]string{
			"kty": "EC", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(ecRaw[1:33]),
			"y": base64.RawURLEncoding.EncodeToString(ecRaw[33:]),
		},
	})
	esInput := base64.RawURLEncoding.EncodeToString(esHdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	esAlg, _ := jwa.Lookup("ES256")
	esSig, err := esAlg.Sign(ecKey, []byte(esInput))
	if err != nil {
		t.Fatal(err)
	}
	if _, oerr := ParseJWTBearerAssertion(esInput+"."+base64.RawURLEncoding.EncodeToString(esSig), clientID, tokenEndpoint, now); oerr == nil || oerr.Reason != ReasonAssertionInvalid {
		t.Fatalf("ES256 jwt-bearer assertion = %v, want %s", oerr, ReasonAssertionInvalid)
	}

	// Legacy EdDSA capability must be rejected.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edHdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": devicekey.CapabilityType, "kid": deviceKeyID})
	edClaims, _ := json.Marshal(map[string]any{
		"sub": userID, "aud": resource, "cnf": map[string]string{"jkt": wkJKT},
		"authorization_details": json.RawMessage(`[{"type":"hub_read"}]`),
		"jti":                   "0123456789abcdef", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	edInput := base64.RawURLEncoding.EncodeToString(edHdr) + "." + base64.RawURLEncoding.EncodeToString(edClaims)
	edCap := edInput + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(edPriv, []byte(edInput)))
	if _, oerr := VerifyCapability(edCap, deviceKeyID, devKey.PublicKey(), now); oerr == nil || oerr.Reason != ReasonCapabilityInvalid {
		t.Fatalf("EdDSA capability = %v, want %s", oerr, ReasonCapabilityInvalid)
	}
}

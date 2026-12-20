package devicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMLDSA65DeviceKeySigningAndRejections(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var rawChallenge [32]byte
	if _, err := rand.Read(rawChallenge[:]); err != nil {
		t.Fatal(err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(rawChallenge[:])

	enrollSig, err := SignEnrollment(priv, challenge)
	if err != nil {
		t.Fatalf("SignEnrollment: %v", err)
	}
	if len(enrollSig) != 4412 {
		t.Fatalf("expected 4412-char ML-DSA-65 signature, got %d", len(enrollSig))
	}
	rawSig, err := base64.RawURLEncoding.Strict().DecodeString(enrollSig)
	if err != nil || len(rawSig) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("decode enroll sig: len=%d err=%v", len(rawSig), err)
	}
	if err := mldsa.Verify(priv.PublicKey(), Message(EnrollmentDomain, rawChallenge[:]), rawSig, nil); err != nil {
		t.Fatalf("mldsa.Verify enroll: %v", err)
	}

	loginSig, err := SignLogin(priv, challenge)
	if err != nil {
		t.Fatalf("SignLogin: %v", err)
	}
	rawLoginSig, err := base64.RawURLEncoding.Strict().DecodeString(loginSig)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(priv.PublicKey(), Message(LoginDomain, rawChallenge[:]), rawLoginSig, nil); err != nil {
		t.Fatalf("mldsa.Verify login: %v", err)
	}
	if err := mldsa.Verify(priv.PublicKey(), Message(EnrollmentDomain, rawChallenge[:]), rawLoginSig, nil); err == nil {
		t.Fatal("login signature verified under enrollment domain")
	}

	capJWT, err := SignCapability(priv, "00000000-0000-0000-0000-000000000001", Capability{
		UserID:               "00000000-0000-0000-0000-000000000002",
		Audience:             "https://hub.example",
		WorkloadThumbprint:   base64.RawURLEncoding.EncodeToString(rawChallenge[:]),
		AuthorizationDetails: json.RawMessage(`[{"type":"hub_read"}]`),
		ExpiresAt:            time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SignCapability: %v", err)
	}
	parts := strings.Split(capJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("capability has %d parts", len(parts))
	}
	hdrBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]string
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr["alg"] != "ML-DSA-65" || hdr["typ"] != CapabilityType {
		t.Fatalf("unexpected capability header: %v", hdr)
	}
	capSig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(priv.PublicKey(), []byte(parts[0]+"."+parts[1]), capSig, nil); err != nil {
		t.Fatalf("mldsa.Verify capability: %v", err)
	}

	// Non-ML-DSA-65 signers must be rejected.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	priv44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	priv87, _ := mldsa.GenerateKey(mldsa.MLDSA87())

	for _, bad := range []crypto.Signer{nil, edPriv, ecPriv, priv44, priv87} {
		if _, err := SignEnrollment(bad, challenge); err == nil {
			t.Fatalf("SignEnrollment accepted %T", bad)
		}
		if _, err := SignLogin(bad, challenge); err == nil {
			t.Fatalf("SignLogin accepted %T", bad)
		}
		if _, err := SignCapability(bad, "kid", Capability{
			UserID:               "u",
			Audience:             "a",
			WorkloadThumbprint:   "j",
			AuthorizationDetails: json.RawMessage(`[{"type":"x"}]`),
			ExpiresAt:            time.Now().Add(time.Hour),
		}); err == nil {
			t.Fatalf("SignCapability accepted %T", bad)
		}
	}

	client, err := NewClient("https://hub.example/api/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, badPub := range []*mldsa.PublicKey{nil, priv44.PublicKey(), priv87.PublicKey()} {
		if _, err := client.BeginEnrollment(t.Context(), "a@example.com", badPub, "test"); err == nil {
			t.Fatalf("BeginEnrollment accepted invalid public key %v", badPub)
		}
	}
}

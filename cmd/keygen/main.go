// Command keygen prints one keys.json entry: a new signing key for -alg
// under -kid, its private key PKCS #8 PEM (an ML-DSA key's seed alone); or,
// with -verify, the verify_keys entry of a signing_keys entry read on stdin.
//
//	go run github.com/open-rails/authkit/cmd/keygen@<version> -alg ML-DSA-65 -kid mldsa65-2026-12
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/internal/keyfile"
	"github.com/open-rails/authkit/keys"
)

func main() {
	alg := flag.String("alg", "ML-DSA-65", "the key's JWS algorithm: "+strings.Join(jwa.Names(), ", "))
	kid := flag.String("kid", "", "the key's id (required unless -verify)")
	verify := flag.Bool("verify", false, "print the verify_keys entry of the signing_keys entry on stdin")
	flag.Parse()
	var out any
	var err error
	if *verify {
		out, err = verifyEntry()
	} else {
		out, err = keyfile.NewSigningEntry(*kid, *alg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func verifyEntry() (keyfile.VerifyEntry, error) {
	var e keyfile.SigningEntry
	dec := json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return keyfile.VerifyEntry{}, fmt.Errorf("read a signing_keys entry: %w", err)
	}
	signer, err := keys.SignerFromPEM(e.KID, e.Alg, []byte(e.PrivateKeyPEM))
	if err != nil {
		return keyfile.VerifyEntry{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return keyfile.VerifyEntry{}, err
	}
	return keyfile.VerifyEntry{KID: signer.KID(), Alg: signer.Algorithm(), PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, nil
}

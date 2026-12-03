package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/keys"
)

// newAppleClientSecretMinter parses the developer .p8 key and returns a
// function that mints a fresh ES256 client secret JWT on each call.
// See https://developer.apple.com/documentation/sign_in_with_apple/generate_and_validate_tokens
func newAppleClientSecretMinter(teamID, keyID, clientID string, privateKeyPEM []byte, ttl time.Duration) (func(context.Context) (string, error), error) {
	if teamID == "" || keyID == "" || clientID == "" || len(privateKeyPEM) == 0 {
		return nil, fmt.Errorf("%w: apple secret needs team id, key id, client id and private key", ErrInvalid)
	}
	block, _ := pem.Decode(privateKeyPEM)
	if block == nil {
		return nil, fmt.Errorf("%w: apple private key is not PEM", ErrInvalid)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if k2, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
			keyAny = k2
		} else {
			return nil, fmt.Errorf("%w: apple private key: %v", ErrInvalid, err)
		}
	}
	ecKey, ok := keyAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: apple private key is not ECDSA", ErrInvalid)
	}
	signer, err := keys.SignerFromKey(keyID, "ES256", ecKey)
	if err != nil {
		return nil, fmt.Errorf("%w: apple private key: %v", ErrInvalid, err)
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return func(ctx context.Context) (string, error) {
		now := time.Now()
		signed, err := jose.Sign(ctx, signer, "JWT", map[string]any{
			"iss": teamID,
			"iat": now.Unix(),
			"exp": now.Add(ttl).Unix(),
			"aud": "https://appleid.apple.com",
			"sub": clientID,
		})
		if err != nil {
			return "", errors.New("apple: sign client secret: " + err.Error())
		}
		return signed, nil
	}, nil
}

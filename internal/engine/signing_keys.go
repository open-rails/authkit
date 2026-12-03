package engine

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/keys"
)

// defaultKeysPath is where External Secrets mounts keys.json by default.
const defaultKeysPath = "/vault/auth"

// signingKeys serves <dir>/keys.json through a hot-reloading keys.Watch
// source. A loopback issuer without one generates a development key first.
func signingKeys(dev *developmentKeys, log *slog.Logger) (*keys.FileSource, error) {
	path := filepath.Join(dev.dir, "keys.json")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if !dev.local {
			return nil, fmt.Errorf("authkit: no JWT signing keys: %s not found; mount keys.json or provide Deps.KeySource", path)
		}
		data, err := developmentKeysJSON()
		if err != nil {
			return nil, err
		}
		if err := dev.generate("keys.json", data); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("authkit: read signing key directory %s: %w", dev.dir, err)
	}
	if dev.local {
		if err := generateTOTPKey(dev); err != nil {
			return nil, err
		}
	}
	src, err := keys.Watch(dev.dir, log)
	if err != nil {
		return nil, fmt.Errorf("authkit: load JWT signing keys from %s: %w", dev.dir, err)
	}
	if err := dev.admit("keys.json or totp.key", src.Development()); err != nil {
		src.Close()
		return nil, err
	}
	return src, nil
}

// developmentKeysJSON is a loopback issuer's keys.json: an RSA key first,
// so ID tokens and AuthKit's own tokens sign RS256, then an Ed25519 key, so
// development signs with more than one key.
func developmentKeysJSON() ([]byte, error) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("authkit: generate development signing key: %w", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("authkit: generate development signing key: %w", err)
	}
	stamp := time.Now().Unix()
	var signing []map[string]string
	for _, k := range []struct {
		kid string
		key crypto.Signer
	}{{fmt.Sprintf("dev-rs256-%d", stamp), rsaKey}, {fmt.Sprintf("dev-eddsa-%d", stamp), edKey}} {
		der, err := x509.MarshalPKCS8PrivateKey(k.key)
		if err != nil {
			return nil, fmt.Errorf("authkit: encode development signing key: %w", err)
		}
		signing = append(signing, map[string]string{"kid": k.kid, "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	}
	return json.Marshal(map[string]any{"development": true, "signing_keys": signing, "verify_keys": []any{}})
}

// signer is the signing key for alg, "" the first; nil when there is none,
// logged when a recipient's algorithm lost its key since New checked it.
func (s *Engine) signer(alg string) keys.Signer {
	signer := keys.SignerFor(s.keys, alg)
	if signer == nil && alg != "" {
		s.log.Error("authkit: no signing key for a recipient's algorithm; its tokens are refused until keys.json has one", "alg", alg)
	}
	return signer
}

// resourceSigner signs a resource's access tokens: in its
// AccessTokenSigningAlg, else with the first key, as for a resource the
// authorization server does not declare (userinfo, this deployment's own).
func (s *Engine) resourceSigner(resource string) keys.Signer {
	r, _ := config.FindResourceServer(s.cfg.AuthorizationServer, resource)
	return s.signer(r.AccessTokenSigningAlg)
}

// idTokenAlg is the algorithm of a client's ID and logout tokens: the one it
// registered, else RS256 (OIDC Registration's default) when a signing key
// has it, else the first signing key's.
func (s *Engine) idTokenAlg(registered string) string {
	if registered != "" {
		return registered
	}
	algs := keys.Algorithms(s.keys)
	if slices.Contains(algs, config.DefaultIDTokenAlg) || len(algs) == 0 {
		return config.DefaultIDTokenAlg
	}
	return algs[0]
}

// idTokenSigner signs a client's ID and logout tokens (idTokenAlg).
func (s *Engine) idTokenSigner(registered string) keys.Signer {
	return s.signer(s.idTokenAlg(registered))
}

// missingSigningAlgorithm refuses a declared client or resource whose
// algorithm no signing key has. A source without signing keys mints
// nothing, so it has none to miss.
func missingSigningAlgorithm(cfg config.Config, src keys.Source, signs bool) error {
	if !signs {
		return nil
	}
	have := keys.Algorithms(src)
	for _, c := range cfg.AuthorizationServer.Clients {
		if c.IDTokenSignedResponseAlg != "" && !slices.Contains(have, c.IDTokenSignedResponseAlg) {
			return fmt.Errorf("authkit: AuthorizationServer client %q: id_token_signed_response_alg %s: no signing key signs it (signing keys: %s)", c.ID, c.IDTokenSignedResponseAlg, strings.Join(have, ", "))
		}
	}
	for _, r := range cfg.AuthorizationServer.Resources {
		if r.AccessTokenSigningAlg != "" && !slices.Contains(have, r.AccessTokenSigningAlg) {
			return fmt.Errorf("authkit: AuthorizationServer resource %q: access_token_signing_alg %s: no signing key signs it (signing keys: %s)", r.ID, r.AccessTokenSigningAlg, strings.Join(have, ", "))
		}
	}
	return nil
}

package engine

import (
	"context"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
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
	"github.com/open-rails/authkit/internal/keyfile"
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
	} else if dev.local {
		if err := dev.rewriteSingleKey(log); err != nil {
			return nil, err
		}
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

// developmentKeysJSON is a loopback issuer's keys.json: an ML-DSA-65 key
// first, AuthKit's default, then an RSA key, so a client naming no algorithm
// gets OIDC's RS256 ID tokens.
func developmentKeysJSON() ([]byte, error) {
	stamp := time.Now().Unix()
	var signing []keyfile.SigningEntry
	for _, alg := range []string{"ML-DSA-65", "RS256"} {
		e, err := keyfile.NewSigningEntry(fmt.Sprintf("dev-%s-%d", strings.ToLower(alg), stamp), alg)
		if err != nil {
			return nil, fmt.Errorf("authkit: development signing key: %w", err)
		}
		signing = append(signing, e)
	}
	return json.Marshal(map[string]any{"development": true, "signing_keys": signing, "verify_keys": []any{}})
}

// rewriteSingleKey rewrites development keys AuthKit generated before v1.65,
// in keys.json's single-key shape: an ML-DSA-65 key first, then the old RSA
// key under its kid. The ML-DSA-65 key is derived from the RSA key, which is
// as secret, so starters at once write the same file. Anything else is left
// for keys.Watch to refuse.
func (d *developmentKeys) rewriteSingleKey(log *slog.Logger) error {
	data, err := keyfile.Read(log, d.dir, "keys.json")
	if err != nil {
		return nil
	}
	old, single := keyfile.ParseSingleKey(data)
	if !single || !old.Development {
		return nil
	}
	kept, err := keys.SignerFromPEM(old.ActiveKeyID, "", []byte(old.ActivePrivateKeyPEM))
	if err != nil {
		return nil
	}
	seed, err := hkdf.Key(sha256.New, []byte(old.ActivePrivateKeyPEM), nil, "authkit development ML-DSA-65 key", 32)
	if err != nil {
		return err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	signing := []keyfile.SigningEntry{
		{KID: old.ActiveKeyID + "-ml-dsa-65", Alg: "ML-DSA-65", PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))},
		{KID: old.ActiveKeyID, Alg: kept.Algorithm(), PrivateKeyPEM: old.ActivePrivateKeyPEM},
	}
	rewritten, err := json.Marshal(map[string]any{"development": true, "signing_keys": signing, "verify_keys": []any{}})
	if err != nil {
		return err
	}
	if err := replaceDevelopmentKey(filepath.Join(d.dir, "keys.json"), rewritten); err != nil {
		return fmt.Errorf("authkit: rewrite development keys.json under %s: %w", d.dir, err)
	}
	log.Info("authkit: rewrote development keys.json from before v1.65: an ML-DSA-65 key signs first, then the old key", "dir", d.dir, "kept_kid", old.ActiveKeyID)
	return nil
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

// guardKeyReload refuses a keys.json reload that drops an algorithm a
// declared client or resource, or a group client, names: the last good keys
// stay, and authkit_signing_keys reports it until a reload passes.
func (s *Engine) guardKeyReload(next keys.Source) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.missingRecipientAlgorithm(ctx, next)
	if err != nil {
		refused := fmt.Errorf("authkit: keys.json reload refused, keeping the last good keys: %w", err)
		s.keysRefused.Store(&refused)
		return err
	}
	s.keysRefused.Store(nil)
	return nil
}

// missingRecipientAlgorithm is missingSigningAlgorithm with the algorithms
// group clients registered, read from the store.
func (s *Engine) missingRecipientAlgorithm(ctx context.Context, src keys.Source) error {
	if err := missingSigningAlgorithm(s.cfg, src, true); err != nil {
		return err
	}
	if !config.GroupClientsEnabled(s.cfg.AuthorizationServer) || s.pg == nil {
		return nil
	}
	registered, err := s.q.GroupOAuthClientSigningAlgs(ctx)
	if err != nil {
		return fmt.Errorf("authkit: read the algorithms group clients registered: %w", err)
	}
	have := keys.Algorithms(src)
	for _, alg := range registered {
		if !slices.Contains(have, alg) {
			return fmt.Errorf("authkit: a group OAuth client registered id_token_signed_response_alg %s: no signing key signs it (signing keys: %s)", alg, strings.Join(have, ", "))
		}
	}
	return nil
}

// signingKeysProblem is the authkit_signing_keys probe: a refused reload, or
// a declared client or resource whose algorithm the current keys lack (a
// host's own source, which no guard holds).
func (s *Engine) signingKeysProblem(context.Context) error {
	if refused := s.keysRefused.Load(); refused != nil {
		return *refused
	}
	return missingSigningAlgorithm(s.cfg, s.keys, s.signs)
}

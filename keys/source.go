package keys

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-rails/authkit/internal/jwa"
	"github.com/open-rails/authkit/internal/keyfile"
	"github.com/open-rails/authkit/internal/keypolicy"
	"github.com/open-rails/authkit/internal/logx"
)

// defaultKeyReloadInterval is how often a FileSource re-stats keys.json:
// short keeps the post-rotation multi-replica skew small (authkit #90).
const defaultKeyReloadInterval = 10 * time.Second

// Source is a deployment's keys: its signing keys and the keys that only
// verify. JWKS publishes both. A Source without signing keys only verifies:
// AuthKit then mints nothing. Validate states the rules a Source keeps; New
// refuses one that breaks them.
type Source interface {
	// Signers are the signing keys, at most one per algorithm, each under
	// its own kid. The first is the default: it signs AuthKit's own access
	// tokens and those of a recipient that names no algorithm.
	Signers() []Signer
	// VerifyKeys are the keys that verify but no longer sign, by kid:
	// retired signing keys, kept until the tokens they signed expire.
	VerifyKeys() map[string]PublicKey
}

// PublicKey is a verification key and the one JWS algorithm it verifies.
// Alg "" binds none: the key verifies every algorithm of its type and
// parameters, as a foreign JWK that names no alg does.
type PublicKey struct {
	Key crypto.PublicKey
	Alg string
}

// SignerFor is src's signing key for alg, or with alg "" its first; nil when
// it has none.
func SignerFor(src Source, alg string) Signer {
	for _, s := range src.Signers() {
		if alg == "" || s.Algorithm() == alg {
			return s
		}
	}
	return nil
}

// Algorithms are src's signing algorithms, the first signer's first.
func Algorithms(src Source) []string {
	signers := src.Signers()
	out := make([]string, 0, len(signers))
	for _, s := range signers {
		out = append(out, s.Algorithm())
	}
	return out
}

// VerificationKeys are every key src verifies with, by kid: each signer's,
// bound to its algorithm, and the verify-only keys.
func VerificationKeys(src Source) map[string]PublicKey {
	out := maps.Clone(src.VerifyKeys())
	if out == nil {
		out = map[string]PublicKey{}
	}
	for _, s := range src.Signers() {
		out[s.KID()] = PublicKey{Key: s.Public(), Alg: s.Algorithm()}
	}
	return out
}

// Validate checks src's keys: every kid is set, without surrounding
// whitespace, and names one key; no two signers share an algorithm; each key
// is within AuthKit's key policy and of a type its algorithm takes; and no
// key is listed twice, since a key has one algorithm.
func Validate(src Source) error {
	seen := map[string]crypto.PublicKey{}
	add := func(kid string, pub crypto.PublicKey, alg string) error {
		if kid == "" || kid != strings.TrimSpace(kid) {
			return fmt.Errorf("key id %q must be set, without surrounding whitespace", kid)
		}
		if _, dup := seen[kid]; dup {
			return fmt.Errorf("key id %q names two keys", kid)
		}
		if err := keypolicy.Validate(pub); err != nil {
			return fmt.Errorf("key %q: %w", kid, err)
		}
		if a, ok := jwa.Lookup(alg); alg != "" && (!ok || !a.Accepts(pub)) {
			return fmt.Errorf("key %q: %T cannot sign %s", kid, pub, alg)
		}
		for other, k := range seen {
			if eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(k) {
				return fmt.Errorf("keys %q and %q are one key: a key has one algorithm", other, kid)
			}
		}
		seen[kid] = pub
		return nil
	}
	algs := map[string]string{}
	for _, s := range src.Signers() {
		switch {
		case s == nil:
			return errors.New("nil signer")
		case s.Algorithm() == "":
			return fmt.Errorf("signing key %q names no algorithm", s.KID())
		case algs[s.Algorithm()] != "":
			return fmt.Errorf("signing keys %q and %q both sign %s: one key per algorithm", algs[s.Algorithm()], s.KID(), s.Algorithm())
		}
		algs[s.Algorithm()] = s.KID()
		if err := add(s.KID(), s.Public(), s.Algorithm()); err != nil {
			return err
		}
	}
	for _, kid := range slices.Sorted(maps.Keys(src.VerifyKeys())) {
		k := src.VerifyKeys()[kid]
		if err := add(kid, k.Key, k.Alg); err != nil {
			return err
		}
	}
	return nil
}

// TOTPSource is a Source that also holds the key encrypting stored
// authenticator-app secrets, 16, 24 or 32 bytes. Without one, TOTP is
// unavailable.
type TOTPSource interface {
	Source
	TOTPKey() []byte
}

// Static is a fixed Source.
type Static struct {
	// Signing are the signing keys, the first the default; at most one per
	// algorithm.
	Signing []Signer
	// Verify are the keys that only verify, by kid.
	Verify map[string]PublicKey
	// TOTP encrypts stored authenticator-app secrets: 16, 24 or 32 bytes.
	TOTP []byte
}

func (s Static) Signers() []Signer                { return slices.Clone(s.Signing) }
func (s Static) VerifyKeys() map[string]PublicKey { return maps.Clone(s.Verify) }
func (s Static) TOTPKey() []byte                  { return s.TOTP }

// FileSource is the Source Watch returns: keys.json, reloaded when it changes
// on disk (re-rendered by Vault Agent), so a signing-key rotation needs no
// restart. Reads are lock-free. A malformed or unreadable file, or one that
// is group- or world-writable, keeps the last good keys and is logged: a bad
// render never bricks signing (authkit #90).
type FileSource struct {
	path     string // directory containing keys.json
	interval time.Duration
	log      *slog.Logger
	cur      atomic.Pointer[fileKeys]
	totp     []byte
	totpDev  bool

	mu        sync.Mutex // serializes Reload; guards lastMod and guards
	lastMod   time.Time
	guards    map[int]func(Source) error
	nextGuard int

	done chan struct{}
	once sync.Once
}

// Watch loads <path>/keys.json (ParseJSON's document, with development true
// when AuthKit generated it) and re-reads it every 10s when it changed; and
// <path>/totp.key when present, the TOTP key (TOTPSource) as base64, hex or
// raw bytes, "development:"-prefixed when AuthKit generated it. It errors
// when path holds no valid keys.json, an invalid totp.key, or either group-
// or world-writable. Close stops the watch; reloads are logged on log (nil is
// slog.Default()).
func Watch(path string, log *slog.Logger) (*FileSource, error) {
	return watch(path, defaultKeyReloadInterval, logx.Or(log))
}

func watch(path string, interval time.Duration, log *slog.Logger) (*FileSource, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("key directory required")
	}
	loaded, err := loadFile(log, path)
	if err != nil {
		return nil, err
	}
	r := &FileSource{path: path, interval: interval, log: log, done: make(chan struct{})}
	if r.totp, r.totpDev, err = loadTOTPKey(log, path); err != nil {
		return nil, err
	}
	r.cur.Store(loaded)
	if mod, modErr := r.keyFileModTime(); modErr == nil {
		r.lastMod = mod
	}
	go r.pollLoop()
	return r, nil
}

func (r *FileSource) Signers() []Signer                { return r.cur.Load().Signers() }
func (r *FileSource) VerifyKeys() map[string]PublicKey { return r.cur.Load().VerifyKeys() }

// Development reports whether keys.json or totp.key is marked as AuthKit
// marks the keys it generates for a loopback issuer.
func (r *FileSource) Development() bool { return r.cur.Load().development || r.totpDev }

// TOTPKey is totp.key's key; nil without one.
func (r *FileSource) TOTPKey() []byte { return r.totp }

func (r *FileSource) keyFilePath() string { return filepath.Join(r.path, "keys.json") }

func (r *FileSource) keyFileModTime() (time.Time, error) {
	fi, err := os.Stat(r.keyFilePath())
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// Reload re-reads keys.json, validates it, and atomically swaps it in. On any
// read/parse/validation failure it KEEPS the current keystore and returns the
// error — it never serves a partial or empty key set. Development keys never
// replace provisioned ones.
func (r *FileSource) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	loaded, err := loadFile(r.log, r.path)
	if err != nil {
		return err
	}
	if loaded.development && !r.cur.Load().development {
		return fmt.Errorf("%s now holds development keys: refusing them in place of provisioned keys", r.keyFilePath())
	}
	for _, check := range r.guards {
		if err := check(loaded); err != nil {
			return fmt.Errorf("%s refused: %w", r.keyFilePath(), err)
		}
	}
	r.cur.Store(loaded)
	return nil
}

// Guard has check pass every reload first: one it refuses keeps the current
// keys, as a malformed file does, and is logged. AuthKit's engine guards the
// algorithms its clients and resources name. remove ends the guard.
func (r *FileSource) Guard(check func(Source) error) (remove func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.guards == nil {
		r.guards = map[int]func(Source) error{}
	}
	id := r.nextGuard
	r.nextGuard++
	r.guards[id] = check
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.guards, id)
	}
}

// Close stops the background poller. Safe to call multiple times; optional for
// process-lifetime sources (primarily for tests and clean shutdown).
func (r *FileSource) Close() {
	if r != nil {
		r.once.Do(func() { close(r.done) })
	}
}

func (r *FileSource) pollLoop() {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
			mod, err := r.keyFileModTime()
			if err != nil {
				continue // transient (e.g. mid-render); keep current keys, retry next tick
			}
			r.mu.Lock()
			unchanged := !mod.After(r.lastMod)
			r.mu.Unlock()
			if unchanged {
				continue
			}
			prev := signingKIDs(r.cur.Load())
			if err := r.Reload(); err != nil {
				r.log.Warn("authkit: keys.json reload failed, keeping current signing keys", "path", r.keyFilePath(), "err", err)
				continue
			}
			r.mu.Lock()
			r.lastMod = mod
			r.mu.Unlock()
			// This log describes only what THIS source observed: the swap is a
			// single atomic pointer store, visible immediately to every reader
			// holding this Source. It makes no claim about which service/
			// process consumes it — that is the caller's responsibility (#238).
			r.log.Info("authkit: reloaded signing keys", "path", r.keyFilePath(), "previous_signing_kids", prev, "signing_kids", signingKIDs(r.cur.Load()))
		}
	}
}

func signingKIDs(src Source) []string {
	var out []string
	for _, s := range src.Signers() {
		out = append(out, s.KID())
	}
	return out
}

// fileKeys is one load of keys.json.
type fileKeys struct {
	Static
	development bool
}

// loadFile loads keys.json under path.
func loadFile(log *slog.Logger, path string) (*fileKeys, error) {
	data, err := keyfile.Read(log, path, "keys.json")
	if err != nil {
		return nil, fmt.Errorf("read keys.json under %s: %w", path, err)
	}
	ks, development, err := parseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(path, "keys.json"), err)
	}
	return &fileKeys{Static: ks, development: development}, nil
}

// ParseJSON parses keys.json's document, as Watch reads it: signing_keys,
// a list of {kid, alg, private_key_pem}, at least one and at most one per
// algorithm, the first the default; and verify_keys, a list of {kid, alg,
// public_key_pem}. alg is optional, a key's type default (RS256, ES256,
// ES384, ES512 by curve, EdDSA, an ML-DSA key's parameter set), except on an
// RSA verify-only key, which names its own. An unknown member, the shape
// before v1.65 (active_key_id), a key outside the key policy or a document
// Validate refuses is an error, as is one marked development (served only
// through Watch).
func ParseJSON(data []byte) (Static, error) {
	ks, development, err := parseJSON(data)
	if err == nil && development {
		err = errors.New("development keys are served only from their key directory (Watch)")
	}
	return ks, err
}

// errSingleKey refuses keys.json's shape before v1.65.
var errSingleKey = errors.New("active_key_id, active_private_key_pem and public_keys are keys.json's shape before AuthKit v1.65.0, which lists signing_keys and verify_keys instead (docs/keys.md): move the key into signing_keys as {kid, private_key_pem}, or make one with `go run github.com/open-rails/authkit/cmd/keygen@latest -alg ML-DSA-65 -kid <kid>`; or delete a development issuer's key directory, and AuthKit generates new keys")

func parseJSON(data []byte) (Static, bool, error) {
	if _, single := keyfile.ParseSingleKey(data); single {
		return Static{}, false, errSingleKey
	}
	var doc struct {
		SigningKeys []keyfile.SigningEntry `json:"signing_keys"`
		VerifyKeys  []keyfile.VerifyEntry  `json:"verify_keys"`
		Development bool                   `json:"development"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return Static{}, false, fmt.Errorf("parse: %w", err)
	}
	if dec.More() {
		return Static{}, false, errors.New("parse: trailing data")
	}
	if len(doc.SigningKeys) == 0 {
		return Static{}, false, errors.New("signing_keys is empty: at least one signing key is required")
	}
	var ks Static
	for i, k := range doc.SigningKeys {
		signer, err := SignerFromPEM(k.KID, k.Alg, []byte(k.PrivateKeyPEM))
		if err != nil {
			return Static{}, false, fmt.Errorf("signing_keys[%d] (%q): %w", i, k.KID, err)
		}
		ks.Signing = append(ks.Signing, signer)
	}
	for i, k := range doc.VerifyKeys {
		pub, err := ParsePublicPEM([]byte(k.PublicKeyPEM))
		if err != nil {
			return Static{}, false, fmt.Errorf("verify_keys[%d] (%q): %w", i, k.KID, err)
		}
		alg := k.Alg
		if _, isRSA := pub.(*rsa.PublicKey); isRSA && alg == "" {
			// It may have signed any of RS* and PS*: a default could disown its tokens.
			return Static{}, false, fmt.Errorf("verify_keys[%d] (%q): an RSA key names its alg", i, k.KID)
		}
		if alg == "" {
			alg = jwa.Default(pub)
		}
		if ks.Verify == nil {
			ks.Verify = map[string]PublicKey{}
		}
		if _, dup := ks.Verify[k.KID]; dup {
			return Static{}, false, fmt.Errorf("verify_keys[%d]: key id %q names two keys", i, k.KID)
		}
		ks.Verify[k.KID] = PublicKey{Key: pub, Alg: alg}
	}
	if err := Validate(ks); err != nil {
		return Static{}, false, err
	}
	return ks, doc.Development, nil
}

// developmentTOTPPrefix marks a totp.key AuthKit generated.
const developmentTOTPPrefix = "development:"

// loadTOTPKey reads dir's totp.key; a missing one is nil.
func loadTOTPKey(log *slog.Logger, dir string) (key []byte, development bool, _ error) {
	raw, err := keyfile.Read(log, dir, "totp.key")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("TOTP key: %w", err)
	}
	s, development := strings.CutPrefix(strings.TrimSpace(string(raw)), developmentTOTPPrefix)
	if key, err = decodeTOTPKey(s); err != nil {
		return nil, false, fmt.Errorf("TOTP key %s: %w", filepath.Join(dir, "totp.key"), err)
	}
	return key, development, nil
}

// decodeTOTPKey accepts base64 (std or URL, padded or not), hex or raw
// bytes, whichever is an AES key length.
func decodeTOTPKey(s string) ([]byte, error) {
	valid := func(n int) bool { return n == 16 || n == 24 || n == 32 }
	if s == "" {
		return nil, errors.New("file is empty")
	}
	if b, err := hex.DecodeString(s); err == nil && valid(len(b)) {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && valid(len(b)) {
			return b, nil
		}
	}
	if valid(len(s)) {
		return []byte(s), nil
	}
	return nil, errors.New("must decode to 16, 24, or 32 bytes (base64, hex, or raw)")
}

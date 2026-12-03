// Package verify verifies AuthKit tokens without a database: access tokens
// and RFC 9068 resource access tokens of the issuers a Verifier trusts,
// checked against their keys (a JWKS, static keys or a live key source). It
// also holds the claims, identity and context helpers and the net/http
// middleware, which authenticate through a *Verifier or an *authkit.Client
// (which adds API keys from its database).
package verify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/cachepolicy"
	"github.com/open-rails/authkit/internal/dpop"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/jwks"
	"github.com/open-rails/authkit/internal/logx"
	"github.com/open-rails/authkit/keys"
	"github.com/redis/go-redis/v9"
)

// Verifier verifies tokens from the issuers added with AddIssuer.
type Verifier struct {
	skew         time.Duration
	replays      *dpop.Replays
	dpopNonces   dpop.NonceSource
	requireNonce bool
	publicURL    string
	hosts        func(ctx context.Context, host string) (bool, error)
	client       *http.Client
	log          *slog.Logger

	mu      sync.RWMutex
	issuers map[string]issuer
	keys    *jwks.Cache // built with the first JWKS issuer
}

// issuer is one trusted issuer: its audiences and exactly one key source.
type issuer struct {
	audiences []string
	local     bool
	jwks      *jwks.Issuer
	static    map[string]keys.PublicKey
	source    keys.Source
}

// VerifierOption configures a Verifier.
type VerifierOption func(*verifierConfig)

type verifierConfig struct {
	skew         time.Duration
	client       *http.Client
	dpop         bool
	redis        redis.UniversalClient
	replays      ReplayStore
	nonceKey     []byte
	storedNonces bool
	publicURL    string
	hosts        func(ctx context.Context, host string) (bool, error)
	log          *slog.Logger
}

// WithSkew sets the clock skew allowed on exp, nbf and iat (default 60s).
func WithSkew(d time.Duration) VerifierOption {
	return func(c *verifierConfig) { c.skew = d }
}

// WithHTTPClient sets the client JWKS are fetched with (default: a
// timeout-bounded client).
func WithHTTPClient(client *http.Client) VerifierOption {
	return func(c *verifierConfig) { c.client = client }
}

// WithDPoP accepts RFC 9449 DPoP-bound tokens, with WithPublicURL. Each proof
// is spent once: in rdb, shared by every replica, or with nil in this
// process's memory, for one node only. While rdb fails, each process records
// proofs on its own. A proof whose iat is more than a minute from this
// server's clock is refused 401 use_dpop_nonce with a server nonce in the
// DPoP-Nonce header (DPoPChallenge); retried with it, the proof is judged by
// the nonce, so a client whose clock is wrong is served (RFC 9449 §9,
// §11.1). Nonces are kept like WithStoredDPoPNonces's.
func WithDPoP(rdb redis.UniversalClient) VerifierOption {
	return func(c *verifierConfig) { c.dpop, c.redis = true, rdb }
}

// ReplayStore spends single-use proofs (DPoP proofs, JWT-bearer and client
// assertions) for every replica: Claim records key as spent until ttl
// elapses and reports false when it already was. An error refuses the proof
// as unavailable; nothing falls back to memory. A host with more than one
// replica and no Redis implements it on the store they share.
type ReplayStore interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// WithReplayStore accepts DPoP-bound tokens like WithDPoP, spending each
// proof in store instead of Redis or memory. A nil store changes nothing.
func WithReplayStore(store ReplayStore) VerifierOption {
	return func(c *verifierConfig) {
		if store != nil {
			c.dpop, c.replays = true, store
		}
	}
}

// WithDPoPNonce requires every DPoP proof to carry a server nonce (RFC 9449
// §9). A proof without a current one is refused 401 use_dpop_nonce with a
// fresh nonce in the DPoP-Nonce header (DPoPChallenge), which the client
// retries with. key, at least 32 random bytes, keys the nonces; every
// replica must share it.
func WithDPoPNonce(key []byte) VerifierOption {
	return func(c *verifierConfig) { c.nonceKey = append([]byte(nil), key...) }
}

// WithStoredDPoPNonces requires every DPoP proof to carry a server nonce
// (RFC 9449 §9), like WithDPoPNonce, but with random nonces kept in
// WithDPoP's Redis, else in this process's memory, instead of a configured
// key.
func WithStoredDPoPNonces() VerifierOption {
	return func(c *verifierConfig) { c.storedNonces = true }
}

// WithPublicHosts admits more hosts than WithPublicURL's: a DPoP proof may
// name WithPublicURL with its host replaced by the request's Host when
// hosts reports true for it. Only the hosts it vouches for are trusted.
func WithPublicHosts(hosts func(ctx context.Context, host string) (bool, error)) VerifierOption {
	return func(c *verifierConfig) { c.hosts = hosts }
}

// WithPublicURL is where clients reach the paths this verifier sees:
// "https://api.example.com", or "https://example.com/api" when a proxy in
// front strips /api. A DPoP proof must name it plus the request's path, the
// rule AuthKit's own routes follow (the issuer). No Host or
// Forwarded header is consulted.
func WithPublicURL(url string) VerifierOption {
	return func(c *verifierConfig) { c.publicURL = strings.TrimRight(strings.TrimSpace(url), "/") }
}

// WithLogger is where the verifier logs its stores failing and recovering
// and its issuers' keys failing to reload (default slog.Default()).
func WithLogger(l *slog.Logger) VerifierOption {
	return func(c *verifierConfig) { c.log = l }
}

// NewVerifier returns a Verifier that trusts no issuer until AddIssuer. It
// panics on a WithDPoPNonce key shorter than 32 bytes.
func NewVerifier(opts ...VerifierOption) *Verifier {
	cfg := verifierConfig{skew: 60 * time.Second}
	for _, o := range opts {
		o(&cfg)
	}
	v := &Verifier{
		skew:      cfg.skew,
		publicURL: cfg.publicURL,
		hosts:     cfg.hosts,
		client:    cfg.client,
		log:       logx.Or(cfg.log),
		issuers:   map[string]issuer{},
	}
	if cfg.dpop {
		v.replays = dpop.NewReplays(cfg.redis, cfg.replays, v.log)
		v.dpopNonces, v.requireNonce = dpop.NewStoredNonces(cfg.redis, v.log), cfg.storedNonces
	}
	if cfg.nonceKey != nil {
		nonces, err := dpop.NewNonces(cfg.nonceKey)
		if err != nil {
			panic("authkit: verify.WithDPoPNonce: " + err.Error())
		}
		v.dpopNonces, v.requireNonce = nonces, true
	}
	return v
}

// IssuerOptions is where an issuer's keys come from: exactly one of JWKSURI,
// Keys and KeySource.
type IssuerOptions struct {
	// JWKSURI is fetched on first use, refreshed every 10 minutes and when an
	// unknown kid arrives. Its keys keep verifying while refreshes fail, up to
	// 4 hours after the last successful fetch; past that the issuer's tokens
	// fail with 503 issuer_keys_unavailable, so blocking the fetch cannot keep
	// a revoked key valid.
	JWKSURI string
	// Keys are static public keys (PEM or JWK), each with its kid. Replace
	// them by calling AddIssuer again.
	Keys []iam.RemoteApplicationKey
	// KeySource is read live on every verification: a co-located, rotating
	// key source such as AuthKit's own.
	KeySource keys.Source
	// HTTPClient fetches JWKSURI in place of the Verifier's client
	// (WithHTTPClient): one allowed a private network for this issuer alone.
	HTTPClient *http.Client

	// IsLocal marks the issuer whose users are this host's own: only its
	// access tokens set Claims.UserID (others set Subject).
	IsLocal bool
}

// AddIssuer trusts issuerID's tokens for any of audiences, replacing an
// earlier registration of it. A failure leaves the earlier one in place.
func (v *Verifier) AddIssuer(issuerID string, audiences []string, opts IssuerOptions) error {
	issuerID = strings.TrimSpace(issuerID)
	if issuerID == "" {
		return errors.New("empty issuer ID")
	}
	var accepted []string
	for _, aud := range audiences {
		if aud = strings.TrimSpace(aud); aud != "" {
			accepted = append(accepted, aud)
		}
	}
	if len(accepted) == 0 {
		// An issuer without audiences would accept its tokens for any.
		return fmt.Errorf("issuer %q needs at least one accepted audience", issuerID)
	}
	is := issuer{audiences: accepted, local: opts.IsLocal}
	sources := 0
	if url := strings.TrimSpace(opts.JWKSURI); url != "" {
		sources++
		is.jwks = &jwks.Issuer{Issuer: issuerID, URL: url, Client: opts.HTTPClient}
	}
	if len(opts.Keys) > 0 {
		sources++
		static, err := jose.StaticKeys(opts.Keys)
		if err != nil {
			return err
		}
		is.static = static
	}
	if opts.KeySource != nil {
		sources++
		is.source = opts.KeySource
	}
	if sources != 1 {
		return fmt.Errorf("issuer %q needs exactly one of JWKSURI, Keys and KeySource", issuerID)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if existing, ok := v.issuers[issuerID]; ok && existing.local && !is.local {
		// A non-local registration must never swap the local signing keys.
		return errors.New("refusing to overwrite local issuer with non-local registration")
	}
	v.issuers[issuerID] = is
	switch {
	case is.jwks != nil:
		if v.keys == nil {
			v.keys = jwks.New(v.client, cachepolicy.IssuerKeys, v.log)
		}
		v.keys.Register(*is.jwks)
	case v.keys != nil:
		v.keys.Drop(issuerID)
	}
	return nil
}

// RemoveIssuer stops trusting issuerID's tokens and drops its cached keys.
func (v *Verifier) RemoveIssuer(issuerID string) {
	issuerID = strings.TrimSpace(issuerID)
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.issuers, issuerID)
	if v.keys != nil {
		v.keys.Drop(issuerID)
	}
}

// Close releases the issuer-key cache's background work. The Verifier keeps
// verifying.
func (v *Verifier) Close() {
	if keys := v.jwks(); keys != nil {
		keys.Close()
	}
}

func (v *Verifier) issuer(iss string) (issuer, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	is, ok := v.issuers[strings.TrimSpace(iss)]
	return is, ok
}

func (v *Verifier) jwks() *jwks.Cache {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys
}

func (v *Verifier) key(ctx context.Context, is issuer, kid string) (keys.PublicKey, error) {
	switch {
	case is.source != nil:
		return jwks.Select(keys.VerificationKeys(is.source), kid)
	case is.jwks != nil:
		return v.jwks().Key(ctx, *is.jwks, kid)
	}
	return jwks.Select(is.static, kid)
}

// VerifyClaims verifies a token's signature, issuer, audience and times and
// returns its raw claims, for host-defined token profiles: it enforces no
// AuthKit token type, subject, permission or sender binding. Use Verify or
// VerifyRequest for AuthKit tokens.
func (v *Verifier) VerifyClaims(ctx context.Context, token string) (map[string]any, error) {
	_, claims, _, err := v.parse(ctx, token)
	return claims, err
}

// parse verifies token's signature under its issuer's keys, then its audience
// and times, and returns its typ, claims and issuer.
func (v *Verifier) parse(ctx context.Context, token string) (string, map[string]any, issuer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", nil, issuer{}, errmodel.E(errmodel.CodeUnauthenticated)
	}
	var match issuer
	var found bool
	keyFor := func(_, kid string, claims map[string]any) (keys.PublicKey, error) {
		if match, found = v.issuer(jose.String(claims, "iss")); !found {
			return keys.PublicKey{}, errmodel.E(errmodel.CodeBadIssuer)
		}
		return v.key(ctx, match, kid)
	}
	typ, claims, err := jose.Verify(token, keyFor)
	// A signature failing under cached JWKS keys may be a rotated key that
	// kept its kid: refetch once (throttled) and retry.
	if errors.Is(err, jose.ErrSignature) && found && match.jwks != nil && v.jwks().Refresh(ctx, *match.jwks) {
		typ, claims, err = jose.Verify(token, keyFor)
	}
	if errmodel.CodeOf(err) == errmodel.CodeIssuerKeysUnavailable {
		// An expired or foreign-audience token is refused as such, not 503.
		if cerr := v.checkClaims(claims, match); found && cerr != nil {
			return "", nil, issuer{}, cerr
		}
		return "", nil, issuer{}, errmodel.As(err)
	}
	if err != nil {
		return "", nil, issuer{}, errmodel.E(errmodel.CodeInvalidToken)
	}
	if err := v.checkClaims(claims, match); err != nil {
		return "", nil, issuer{}, err
	}
	return typ, claims, match, nil
}

// checkClaims enforces the audience and exp/nbf/iat with skew.
func (v *Verifier) checkClaims(claims map[string]any, is issuer) error {
	aud := jose.Audiences(claims)
	ok := false
	for _, want := range is.audiences {
		for _, have := range aud {
			ok = ok || have == want
		}
	}
	if !ok {
		return errmodel.E(errmodel.CodeBadAudience)
	}
	now := time.Now()
	exp, ok := jose.Time(claims, "exp")
	if !ok {
		return errmodel.E(errmodel.CodeMissingExp)
	}
	if exp.Before(now.Add(-v.skew)) {
		return errmodel.E(errmodel.CodeTokenExpired)
	}
	for _, key := range []string{"nbf", "iat"} {
		if t, ok := jose.Time(claims, key); ok && t.After(now.Add(v.skew)) {
			return errmodel.E(errmodel.CodeTokenNotYetValid)
		}
	}
	return nil
}

// IssuerKeyStatus is one JWKS issuer's key-refresh state: key count,
// freshness, the age of the last successful fetch against MaxStale, and the
// last error.
type IssuerKeyStatus = jwks.Status

// IssuerKeyStatuses reports every JWKS issuer's key state, sorted by issuer.
func (v *Verifier) IssuerKeyStatuses() []IssuerKeyStatus {
	if keys := v.jwks(); keys != nil {
		return keys.Statuses()
	}
	return nil
}

// CheckIssuerKeys is a health probe: it fails naming every JWKS issuer whose
// last key fetch failed, with the age of its keys and whether they are past
// MaxStale (its tokens then fail closed). Other issuers are unaffected. It
// retries a failing issuer through the key cache (at most every 5 seconds),
// so the probe turns healthy once the issuer recovers, without token traffic.
func (v *Verifier) CheckIssuerKeys(ctx context.Context) error {
	if keys := v.jwks(); keys != nil {
		return keys.Check(ctx)
	}
	return nil
}

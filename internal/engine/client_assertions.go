package engine

// private_key_jwt client authentication (RFC 7523 §2.2, OIDC Core §9): a
// group client signs an assertion with a key its jwks_uri publishes, fetched
// through the SSRF-guarded client and cached like trusted issuers' keys.

import (
	"context"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/netguard"
	"github.com/open-rails/authkit/verify"
)

type clientAssertionVerifier struct {
	v        *verify.Verifier
	registry *issuerKeyRegistry
}

func (s *Engine) clientAssertionVerifier() *clientAssertionVerifier {
	s.clientAssertionsMu.Lock()
	defer s.clientAssertionsMu.Unlock()
	if s.clientAssertions == nil {
		s.clientAssertions = &clientAssertionVerifier{
			v: verify.NewVerifier(
				verify.WithSkew(authflow.AssertionSkew),
				verify.WithHTTPClient(netguard.Client(netguard.DefaultTimeout, config.Tuned(s.cfg).PrivateNetworkJWKS)),
				verify.WithLogger(s.log),
			),
			registry: newIssuerKeyRegistry(),
		}
	}
	return s.clientAssertions
}

func (s *Engine) existingClientAssertionVerifier() *clientAssertionVerifier {
	s.clientAssertionsMu.Lock()
	defer s.clientAssertionsMu.Unlock()
	return s.clientAssertions
}

func (s *Engine) hasClientAssertion(clientID string) bool {
	cv := s.existingClientAssertionVerifier()
	return cv != nil && cv.registry.has(clientID)
}

func (cv *clientAssertionVerifier) registeredIDs() []string {
	return cv.registry.ids()
}

func (cv *clientAssertionVerifier) evictIdle(now time.Time) {
	for _, id := range cv.registry.evictIdle(now) {
		cv.v.RemoveIssuer(id)
	}
}

func (s *Engine) evictClientAssertion(clientID string) {
	if clientID == "" {
		return
	}
	cv := s.existingClientAssertionVerifier()
	if cv == nil {
		return
	}
	cv.registry.remove(clientID)
	cv.v.RemoveIssuer(clientID)
}

// AuthenticateClientAssertion checks a private_key_jwt client's assertion:
// signed by its keys, iss and sub its id, aud this issuer or its token
// endpoint, at most five minutes to live, its jti spent once.
func (s *Engine) AuthenticateClientAssertion(ctx context.Context, client authflow.OAuthClient, assertion string) error {
	invalid := &authflow.OAuthError{Code: authflow.OAuthInvalidClient, Description: "client authentication failed", Status: 401}
	if client.Group == nil || client.Group.AuthMethod != iam.OAuthClientPrivateKeyJWT || assertion == "" || len(assertion) > 16<<10 {
		return invalid
	}
	now := s.nowTime()
	cv := s.clientAssertionVerifier()
	if !cv.registry.isCurrent(client.ID, client.Group.UpdatedAt, now) {
		audiences := []string{s.cfg.Issuer}
		if endpoint := s.oauthTokenEndpoint(); endpoint != "" {
			audiences = append(audiences, endpoint)
		}
		if err := cv.v.AddIssuer(client.ID, audiences, verify.IssuerOptions{JWKSURI: client.Group.JWKSURI}); err != nil {
			return invalid
		}
		for _, evicted := range cv.registry.record(client.ID, client.Group.UpdatedAt, now) {
			cv.v.RemoveIssuer(evicted)
		}
	}
	claims, err := cv.v.VerifyClaims(ctx, assertion)
	if err != nil {
		return invalid
	}
	if jose.String(claims, "iss") != client.ID || jose.String(claims, "sub") != client.ID {
		return invalid
	}
	return s.verifyAssertionTimingAndReplay(ctx, assertionCheck{
		claims:          claims,
		now:             now,
		maxLifetime:     5 * time.Minute,
		forbidJTIWS:     true,
		replayKeyPrefix: "client-assertion:",
		replaySubject:   client.ID,
		expiredErr:      invalid,
		tooLongErr:      invalid,
		badJTIErr:       invalid,
		replayedErr:     invalid,
	})
}

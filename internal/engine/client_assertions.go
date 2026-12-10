package engine

// private_key_jwt client authentication (RFC 7523 §2.2, OIDC Core §9): a
// group client signs an assertion with a key its jwks_uri publishes, fetched
// through the SSRF-guarded client and cached like trusted issuers' keys.

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/netguard"
	"github.com/open-rails/authkit/verify"
)

type clientAssertionVerifier struct {
	v          *verify.Verifier
	mu         sync.Mutex
	registered map[string]registeredIssuer // client id -> its keys' version and last use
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
			registered: map[string]registeredIssuer{},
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
	if cv == nil {
		return false
	}
	cv.mu.Lock()
	_, ok := cv.registered[clientID]
	cv.mu.Unlock()
	return ok
}

func (cv *clientAssertionVerifier) registeredIDs() []string {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	out := make([]string, 0, len(cv.registered))
	for id := range cv.registered {
		out = append(out, id)
	}
	return out
}

func (cv *clientAssertionVerifier) evictIdle(now time.Time) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	for id, rec := range cv.registered {
		if !rec.lastUsedAt.IsZero() && now.Sub(rec.lastUsedAt) > registeredIssuerIdleTTL {
			delete(cv.registered, id)
			cv.v.RemoveIssuer(id)
		}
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
	cv.mu.Lock()
	delete(cv.registered, clientID)
	cv.v.RemoveIssuer(clientID)
	cv.mu.Unlock()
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
	cv.mu.Lock()
	if rec, ok := cv.registered[client.ID]; !ok || !rec.updatedAt.Equal(client.Group.UpdatedAt) {
		audiences := []string{s.cfg.Issuer}
		if endpoint := s.oauthTokenEndpoint(); endpoint != "" {
			audiences = append(audiences, endpoint)
		}
		if err := cv.v.AddIssuer(client.ID, audiences, verify.IssuerOptions{JWKSURI: client.Group.JWKSURI}); err != nil {
			cv.mu.Unlock()
			return invalid
		}
		if !ok && len(cv.registered) >= maxRegisteredIssuers {
			for id, r := range cv.registered {
				if !r.lastUsedAt.IsZero() && now.Sub(r.lastUsedAt) > registeredIssuerIdleTTL {
					delete(cv.registered, id)
					cv.v.RemoveIssuer(id)
				}
			}
			if len(cv.registered) >= maxRegisteredIssuers {
				var oldestID string
				var oldestAt time.Time
				for id, r := range cv.registered {
					if oldestID == "" || r.lastUsedAt.Before(oldestAt) {
						oldestID, oldestAt = id, r.lastUsedAt
					}
				}
				if oldestID != "" {
					delete(cv.registered, oldestID)
					cv.v.RemoveIssuer(oldestID)
				}
			}
		}
		cv.registered[client.ID] = registeredIssuer{updatedAt: client.Group.UpdatedAt, lastUsedAt: now}
	} else {
		rec.lastUsedAt = now
		cv.registered[client.ID] = rec
	}
	cv.mu.Unlock()
	claims, err := cv.v.VerifyClaims(ctx, assertion)
	if err != nil {
		return invalid
	}
	exp, ok := jose.Time(claims, "exp")
	jti := jose.String(claims, "jti")
	switch {
	case jose.String(claims, "iss") != client.ID, jose.String(claims, "sub") != client.ID:
		return invalid
	case !ok || !now.Before(exp.Add(authflow.AssertionSkew)) || exp.After(now.Add(5*time.Minute+authflow.AssertionSkew)):
		return invalid
	case len(jti) < 16 || len(jti) > 128 || strings.ContainsAny(jti, " \t\r\n"):
		return invalid
	}
	ttl := exp.Sub(now) + authflow.AssertionSkew + time.Second
	if ttl <= 0 {
		return invalid
	}
	fresh, err := s.replays.Claim(ctx, "client-assertion:"+client.ID+":"+jti, ttl)
	if err != nil {
		return err
	}
	if !fresh {
		return invalid
	}
	return nil
}

package engine

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/jose"
)

const (
	registeredIssuerIdleTTL = 24 * time.Hour
	maxRegisteredIssuers    = 4096
)

type registeredIssuer struct {
	updatedAt  time.Time
	lastUsedAt time.Time
}

// issuerKeyRegistry tracks versioned issuer/client key registrations with
// bounded size and idle/LRU eviction. It is shared by private_key_jwt client
// assertions and resource-server trusted remote applications.
type issuerKeyRegistry struct {
	mu         sync.Mutex
	entries    map[string]registeredIssuer
	maxEntries int
	idleTTL    time.Duration
}

func newIssuerKeyRegistry() *issuerKeyRegistry {
	return &issuerKeyRegistry{
		entries:    map[string]registeredIssuer{},
		maxEntries: maxRegisteredIssuers,
		idleTTL:    registeredIssuerIdleTTL,
	}
}

func (r *issuerKeyRegistry) has(id string) bool {
	r.mu.Lock()
	_, ok := r.entries[id]
	r.mu.Unlock()
	return ok
}

func (r *issuerKeyRegistry) ids() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.entries))
	for id := range r.entries {
		out = append(out, id)
	}
	return out
}

// isCurrent reports whether id is already registered at updatedAt and, when so,
// refreshes its lastUsedAt timestamp.
func (r *issuerKeyRegistry) isCurrent(id string, updatedAt, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.entries[id]
	if !ok || !rec.updatedAt.Equal(updatedAt) {
		return false
	}
	rec.lastUsedAt = now
	r.entries[id] = rec
	return true
}

// record stores id's current version and returns any idle or least-recently-used
// IDs evicted to stay within maxEntries.
func (r *issuerKeyRegistry) record(id string, updatedAt, now time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var evicted []string
	if _, exists := r.entries[id]; !exists && len(r.entries) >= r.maxEntries {
		for k, rec := range r.entries {
			if !rec.lastUsedAt.IsZero() && now.Sub(rec.lastUsedAt) > r.idleTTL {
				evicted = append(evicted, k)
			}
		}
		if len(r.entries)-len(evicted) >= r.maxEntries {
			var oldestID string
			var oldestAt time.Time
			for k, rec := range r.entries {
				if oldestID == "" || rec.lastUsedAt.Before(oldestAt) {
					oldestID, oldestAt = k, rec.lastUsedAt
				}
			}
			if oldestID != "" {
				evicted = append(evicted, oldestID)
			}
		}
		for _, k := range evicted {
			delete(r.entries, k)
		}
	}
	r.entries[id] = registeredIssuer{updatedAt: updatedAt, lastUsedAt: now}
	return evicted
}

// evictIdle removes and returns all entries idle longer than idleTTL.
func (r *issuerKeyRegistry) evictIdle(now time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var stale []string
	for id, rec := range r.entries {
		if !rec.lastUsedAt.IsZero() && now.Sub(rec.lastUsedAt) > r.idleTTL {
			delete(r.entries, id)
			stale = append(stale, id)
		}
	}
	return stale
}

func (r *issuerKeyRegistry) remove(id string) {
	r.mu.Lock()
	delete(r.entries, id)
	r.mu.Unlock()
}

type assertionCheck struct {
	claims          map[string]any
	now             time.Time
	maxLifetime     time.Duration
	forbidJTIWS     bool
	replayKeyPrefix string
	replaySubject   string
	expiredErr      error
	tooLongErr      error
	badJTIErr       error
	replayedErr     error
	hashSubjectJTI  bool
}

// validateAssertionTiming checks an RFC 7523 assertion's jti and exp bounds
// without spending the replay jti yet.
func validateAssertionTiming(c assertionCheck) (jti string, ttl time.Duration, err error) {
	jti = jose.String(c.claims, "jti")
	if len(jti) < 16 || len(jti) > 128 || (c.forbidJTIWS && strings.ContainsAny(jti, " \t\r\n")) {
		return "", 0, c.badJTIErr
	}
	exp, ok := jose.Time(c.claims, "exp")
	if !ok || !c.now.Before(exp.Add(authflow.AssertionSkew)) {
		return "", 0, c.expiredErr
	}
	if exp.After(c.now.Add(c.maxLifetime + authflow.AssertionSkew)) {
		return "", 0, c.tooLongErr
	}
	ttl = exp.Sub(c.now) + authflow.AssertionSkew + time.Second
	if ttl <= 0 {
		return "", 0, c.expiredErr
	}
	return jti, ttl, nil
}

// claimAssertionReplay atomically spends an already-validated assertion jti.
func (s *Engine) claimAssertionReplay(ctx context.Context, c assertionCheck, jti string, ttl time.Duration) error {
	key := c.replayKeyPrefix + c.replaySubject + ":" + jti
	if c.hashSubjectJTI {
		key = c.replayKeyPrefix + jtiKey(c.replaySubject, jti)
	}
	fresh, err := s.replays.Claim(ctx, key, ttl)
	if err != nil {
		return err
	}
	if !fresh {
		return c.replayedErr
	}
	return nil
}

// verifyAssertionTimingAndReplay checks an RFC 7523 assertion's exp lifetime
// and jti format, and atomically claims the jti in the replay store.
func (s *Engine) verifyAssertionTimingAndReplay(ctx context.Context, c assertionCheck) error {
	jti, ttl, err := validateAssertionTiming(c)
	if err != nil {
		return err
	}
	return s.claimAssertionReplay(ctx, c, jti, ttl)
}

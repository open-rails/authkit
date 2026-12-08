package dpop

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/open-rails/authkit/internal/redisfallback"
	"github.com/open-rails/authkit/internal/secret"
)

const (
	replayPrefix = "authkit:spent:"
	// maxSpent bounds the keys held in memory; past it claims are refused
	// until expired ones are swept.
	maxSpent   = 100_000
	sweepEvery = time.Minute
)

var (
	errReplaysFull = errors.New("dpop: in-memory replay store is full")
	errRedisDown   = errors.New("dpop: Redis replay store unavailable")
)

// Store spends single-use keys for every replica: Claim records key as spent
// for ttl and reports false when it already was (verify.ReplayStore).
type Store interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// Replays records spent single-use proofs (DPoP proofs, JWT-bearer
// assertions) until they expire: in the host's Store when given, else in
// Redis, shared by every replica, else in this process's memory (one node).
// A failing Store or Redis refuses the proof: a spend another replica cannot
// see is no spend. A Redis claim that fails is tried once more first.
type Replays struct {
	store Store
	rdb   redis.UniversalClient
	gate  *redisfallback.Gate
	mu    sync.Mutex
	spent map[string]time.Time
	swept time.Time
}

// NewReplays spends proofs in store, else in rdb, else in memory; log hears
// of rdb failing and recovering.
func NewReplays(rdb redis.UniversalClient, store Store, log *slog.Logger) *Replays {
	if isNil(rdb) {
		rdb = nil
	}
	if isNil(store) {
		store = nil
	}
	return &Replays{store: store, rdb: rdb, spent: map[string]time.Time{}, swept: time.Now(), gate: redisfallback.New(log,
		"authkit: Redis replay store failed; single-use proofs are refused until Redis recovers",
		"authkit: Redis replay store recovered")}
}

// Claim is a ReplayGuard: it records key as spent for ttl, and reports false
// when it already was.
func (r *Replays) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if r.store != nil {
		return r.store.Claim(ctx, key, ttl)
	}
	if r.rdb != nil {
		// The claim's own token tells a retry whose first attempt reached
		// Redis, its reply lost, that the spend is its own.
		claim := secret.Token(16)
		claimed, ok := redisfallback.Retry(ctx, r.gate, func(ctx context.Context) (bool, error) {
			return claimScript.Run(ctx, r.rdb, []string{replayPrefix + key}, claim, max(ttl.Milliseconds(), 1)).Bool()
		})
		if !ok {
			return false, errRedisDown
		}
		return claimed, nil
	}
	return r.claimInMemory(key, ttl)
}

// claimScript spends KEYS[1] for ARGV[2] ms as claim ARGV[1]: 1 when this
// claim holds it, 0 when another spent it.
var claimScript = redis.NewScript(`
if redis.call("SET", KEYS[1], ARGV[1], "NX", "PX", ARGV[2]) then return 1 end
if redis.call("GET", KEYS[1]) == ARGV[1] then return 1 end
return 0
`)

func (r *Replays) claimInMemory(key string, ttl time.Duration) (bool, error) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if until, ok := r.spent[key]; ok && now.Before(until) {
		return false, nil
	}
	if since := now.Sub(r.swept); since >= sweepEvery || (len(r.spent) >= maxSpent && since >= time.Second) {
		for k, until := range r.spent {
			if !now.Before(until) {
				delete(r.spent, k)
			}
		}
		r.swept = now
	}
	if len(r.spent) >= maxSpent {
		return false, errReplaysFull
	}
	r.spent[key] = now.Add(ttl)
	return true, nil
}

// isNil reports a nil interface, including one holding a nil pointer.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

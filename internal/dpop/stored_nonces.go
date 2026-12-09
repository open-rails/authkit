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

const noncePrefix = "authkit:dpop-nonce:"

// StoredNonces are random server nonces kept for NonceLifetime with their
// issue time: in Redis when given, shared by every replica, else in this
// process's memory (one node), which also takes over while Redis fails. A
// process hands out one nonce at a time, a new one each minute. No key is
// configured. A nonce lost with its store fails once; the client retries
// with the fresh one.
type StoredNonces struct {
	rdb  redis.UniversalClient
	gate *redisfallback.Gate
	mu   sync.Mutex
	last storedNonce // the newest this one put in Redis
}

type storedNonce struct {
	value string
	at    time.Time
}

// NewStoredNonces keeps nonces in rdb, or in memory when rdb is nil; log
// hears of rdb failing and recovering.
func NewStoredNonces(rdb redis.UniversalClient, log *slog.Logger) *StoredNonces {
	if v := reflect.ValueOf(rdb); rdb != nil && v.Kind() == reflect.Pointer && v.IsNil() {
		rdb = nil
	}
	return &StoredNonces{rdb: rdb, gate: redisfallback.New(log,
		"authkit: Redis DPoP nonce store failed; each process issues nonces on its own until Redis recovers",
		"authkit: Redis DPoP nonce store recovered")}
}

// Issue is the nonce being handed out, a new one once it is a minute old.
func (n *StoredNonces) Issue(ctx context.Context) string {
	now := time.Now()
	if n.rdb != nil {
		n.mu.Lock()
		last := n.last
		n.mu.Unlock()
		if last.value != "" && now.Sub(last.at) < nonceRotation {
			return last.value
		}
		if ctx.Err() != nil {
			return ""
		}
		next := storedNonce{value: secret.Token(16), at: now}
		if _, ok := redisfallback.Run(ctx, n.gate, func(ctx context.Context) (bool, error) {
			return true, n.rdb.Set(ctx, noncePrefix+next.value, next.at.Unix(), NonceLifetime).Err()
		}); ok {
			n.mu.Lock()
			n.last = next
			n.mu.Unlock()
			return next.value
		}
		// An aborted caller must not mint a process-local fallback nonce while
		// Redis is healthy.
		if ctx.Err() != nil {
			return ""
		}
	}
	return local.issue(now)
}

// Issued is when nonce was issued, if it is current.
func (n *StoredNonces) Issued(ctx context.Context, nonce string) (time.Time, bool) {
	if len(nonce) != 22 {
		return time.Time{}, false
	}
	if at, ok := local.issued(nonce, time.Now()); ok {
		return at, true
	}
	if n.rdb == nil {
		return time.Time{}, false
	}
	unix, ok := redisfallback.Run(ctx, n.gate, func(ctx context.Context) (int64, error) {
		unix, err := n.rdb.Get(ctx, noncePrefix+nonce).Int64()
		if errors.Is(err, redis.Nil) {
			return 0, nil
		}
		return unix, err
	})
	if !ok {
		return time.Time{}, false
	}
	if unix > 0 {
		return time.Unix(unix, 0), true
	}
	// A nonce Redis no longer holds is handed out no more.
	n.mu.Lock()
	if n.last.value == nonce {
		n.last = storedNonce{}
	}
	n.mu.Unlock()
	return time.Time{}, false
}

// local holds the nonces this process issued without Redis. Every
// StoredNonces shares it: a process's verifiers serve one node.
var local localNonces

type localNonces struct {
	mu   sync.Mutex
	list []storedNonce // oldest first, none past NonceLifetime
}

func (l *localNonces) issue(now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire(now)
	if k := len(l.list); k > 0 && now.Sub(l.list[k-1].at) < nonceRotation {
		return l.list[k-1].value
	}
	next := storedNonce{value: secret.Token(16), at: now}
	l.list = append(l.list, next)
	return next.value
}

func (l *localNonces) issued(nonce string, now time.Time) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire(now)
	for _, s := range l.list {
		if s.value == nonce {
			return s.at, true
		}
	}
	return time.Time{}, false
}

func (l *localNonces) expire(now time.Time) {
	i := 0
	for i < len(l.list) && now.Sub(l.list[i].at) >= NonceLifetime {
		i++
	}
	l.list = l.list[i:]
}

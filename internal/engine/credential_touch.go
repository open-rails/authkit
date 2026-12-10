package engine

import (
	"context"
	"sync"
	"time"
)

const (
	credentialTouchCooldown    = time.Minute
	credentialTouchMaxInflight = 32
	credentialTouchMaxTracked  = 65_536
	credentialTouchTimeout     = 5 * time.Second
)

// credentialToucher bounds and deduplicates best-effort asynchronous last-used
// writes for API keys and personal access tokens. Its zero value is ready to use.
type credentialToucher struct {
	mu          sync.Mutex
	seen        map[string]time.Time
	inflight    int
	cooldown    time.Duration
	maxInflight int
	maxTracked  int
	timeout     time.Duration
}

func (t *credentialToucher) touch(now time.Time, key string, fn func(context.Context)) bool {
	if key == "" || fn == nil {
		return false
	}
	t.mu.Lock()
	cooldown := t.cooldown
	if cooldown <= 0 {
		cooldown = credentialTouchCooldown
	}
	maxInflight := t.maxInflight
	if maxInflight <= 0 {
		maxInflight = credentialTouchMaxInflight
	}
	maxTracked := t.maxTracked
	if maxTracked <= 0 {
		maxTracked = credentialTouchMaxTracked
	}
	timeout := t.timeout
	if timeout <= 0 {
		timeout = credentialTouchTimeout
	}
	if t.inflight >= maxInflight {
		t.mu.Unlock()
		return false
	}
	if last, ok := t.seen[key]; ok && now.Sub(last) < cooldown {
		t.mu.Unlock()
		return false
	}
	if t.seen == nil {
		t.seen = make(map[string]time.Time)
	}
	if len(t.seen) >= maxTracked {
		for k, ts := range t.seen {
			if now.Sub(ts) >= cooldown {
				delete(t.seen, k)
			}
		}
		if len(t.seen) >= maxTracked {
			clear(t.seen)
		}
	}
	t.seen[key] = now
	t.inflight++
	t.mu.Unlock()

	go func() {
		defer func() {
			t.mu.Lock()
			t.inflight--
			t.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		fn(ctx)
	}()
	return true
}

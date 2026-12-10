package jwks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/helpers/cache"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestCacheIdleEvictionStopsZombieProbes(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksJSON, err := json.Marshal(keys.JWKS{Keys: []keys.JWK{keys.PublicJWK(pub, "k1", "EdDSA")}})
	if err != nil {
		t.Fatal(err)
	}

	var down atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "gone", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksJSON)
		_, _ = w.Write([]byte("\n"))
	}))
	defer srv.Close()

	clk := &fakeClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	opts := cache.Options{
		Name:           "test_jwks_idle",
		RefreshAfter:   10 * time.Minute,
		MaxStale:       time.Hour,
		LoadTimeout:    2 * time.Second,
		FailureBackoff: 5 * time.Second,
		Clock:          clk,
	}
	c := New(srv.Client(), opts, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.idleTTL = 2 * time.Hour
	defer c.Close()

	is := Issuer{Issuer: "https://deleted.example.com", URL: srv.URL}
	c.Register(is)

	if _, err := c.Key(context.Background(), is, "k1"); err != nil {
		t.Fatalf("initial Key() failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}

	// Simulate remote issuer outage within idleTTL: Check probes and surfaces failure.
	down.Store(true)
	clk.Advance(15 * time.Minute)
	if err := c.Check(context.Background()); err == nil {
		// Reload may run asynchronously via helpers/cache; poll briefly.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err = c.Check(context.Background()); err != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err == nil {
			t.Fatal("expected Check() to report failing issuer while within idleTTL")
		}
	}

	// Advance past idleTTL with no token traffic: Check evicts zombie entry and stops probing.
	clk.Advance(3 * time.Hour)
	hitsBefore := hits.Load()
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("expected Check() to succeed after idle eviction, got: %v", err)
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("expected no zombie JWKS probes after idle eviction, got %d new hits", hits.Load()-hitsBefore)
	}
	if got := c.Statuses(); len(got) != 0 {
		t.Fatalf("expected 0 statuses after idle eviction, got %d", len(got))
	}

	// If traffic resumes later once issuer is healthy again, Key() seamlessly re-populates health.
	down.Store(false)
	if _, err := c.Key(context.Background(), is, "k1"); err != nil {
		t.Fatalf("Key() after idle eviction failed: %v", err)
	}
	if got := c.Statuses(); len(got) != 1 {
		t.Fatalf("expected 1 status after Key() resumed, got %d", len(got))
	}
}

func TestCacheMaxEntriesCap(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	opts := cache.Options{
		Name:         "test_jwks_cap",
		RefreshAfter: 10 * time.Minute,
		MaxStale:     time.Hour,
		Clock:        clk,
	}
	c := New(nil, opts, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.maxEntries = 3
	defer c.Close()

	for _, iss := range []string{"iss-1", "iss-2", "iss-3", "iss-4", "iss-5"} {
		clk.Advance(time.Second)
		c.Register(Issuer{Issuer: iss, URL: "https://" + iss + "/jwks"})
	}
	statuses := c.Statuses()
	if len(statuses) != 3 {
		t.Fatalf("len(statuses) = %d, want 3", len(statuses))
	}
	want := []string{"iss-3", "iss-4", "iss-5"}
	for i, w := range want {
		if statuses[i].Issuer != w {
			t.Fatalf("statuses[%d] = %q, want %q", i, statuses[i].Issuer, w)
		}
	}
}

func TestCacheDrainsBodyForKeepAliveReuse(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksJSON, err := json.Marshal(keys.JWKS{Keys: []keys.JWK{keys.PublicJWK(pub, "k1", "EdDSA")}})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	conns := map[string]int{}
	var status atomic.Int32
	status.Store(http.StatusInternalServerError)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		conns[r.RemoteAddr]++
		mu.Unlock()
		code := int(status.Load())
		w.WriteHeader(code)
		if code != http.StatusOK {
			_, _ = w.Write([]byte("temporary failure body"))
			return
		}
		_, _ = w.Write(jwksJSON)
		_, _ = w.Write([]byte("   \n"))
	}))
	defer srv.Close()

	c := New(srv.Client(), cache.Options{Name: "test_jwks_drain", RefreshAfter: time.Minute, MaxStale: time.Hour}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer c.Close()

	is := Issuer{Issuer: "https://keepalive.example.com", URL: srv.URL}
	_, _, _ = c.get(context.Background(), is)
	status.Store(http.StatusOK)
	if _, _, err := c.get(context.Background(), is); err != nil {
		t.Fatalf("second get failed: %v", err)
	}
	if _, _, err := c.get(context.Background(), is); err != nil {
		t.Fatalf("third get failed: %v", err)
	}
	mu.Lock()
	distinct := len(conns)
	mu.Unlock()
	if distinct != 1 {
		t.Fatalf("expected 1 reused HTTP/1.1 connection, got %d", distinct)
	}
}

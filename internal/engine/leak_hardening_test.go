package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/provider"
	"github.com/open-rails/authkit/verify"
)

func TestCredentialToucherDedupAndConcurrencyCap(t *testing.T) {
	var ct credentialToucher
	ct.cooldown = time.Minute
	ct.maxInflight = 2
	ct.maxTracked = 4
	ct.timeout = 2 * time.Second

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	block := make(chan struct{})
	started := make(chan string, 10)
	var hasDeadline atomic.Bool

	run := func(id string) func(context.Context) {
		return func(ctx context.Context) {
			if _, ok := ctx.Deadline(); ok {
				hasDeadline.Store(true)
			}
			started <- id
			<-block
		}
	}

	// First call for key-1 starts.
	if !ct.touch(base, "api_key:k1", run("k1")) {
		t.Fatal("first touch for k1 should spawn")
	}
	<-started
	if !hasDeadline.Load() {
		t.Fatal("touch context must have a deadline")
	}

	// Duplicate call within cooldown is skipped.
	if ct.touch(base.Add(30*time.Second), "api_key:k1", run("k1-dup")) {
		t.Fatal("duplicate touch within cooldown should be skipped")
	}

	// Second distinct key fills concurrency cap (2).
	if !ct.touch(base, "pat:p1", run("p1")) {
		t.Fatal("touch for p1 should spawn within concurrency cap")
	}
	<-started

	// Third distinct key while 2 are in flight is dropped non-blocking.
	if ct.touch(base, "pat:p2", run("p2")) {
		t.Fatal("touch should be dropped when concurrency cap is saturated")
	}

	// Release in-flight touches and wait for slots to free.
	close(block)
	waitUntil(t, func() bool {
		ct.mu.Lock()
		defer ct.mu.Unlock()
		return ct.inflight == 0
	})

	// After cooldown elapses, k1 can be touched again.
	done := make(chan struct{})
	if !ct.touch(base.Add(time.Minute), "api_key:k1", func(context.Context) { close(done) }) {
		t.Fatal("touch after cooldown should spawn")
	}
	<-done

	// Churn distinct keys past maxTracked; map size remains bounded.
	t1 := base.Add(2 * time.Minute)
	for i := range 10 {
		ch := make(chan struct{})
		key := "api_key:churn-" + string(rune('a'+i))
		if !ct.touch(t1, key, func(context.Context) { close(ch) }) {
			t.Fatalf("unexpected drop for %s", key)
		}
		<-ch
		waitUntil(t, func() bool {
			ct.mu.Lock()
			defer ct.mu.Unlock()
			return ct.inflight == 0
		})
	}
	ct.mu.Lock()
	n := len(ct.seen)
	ct.mu.Unlock()
	if n > ct.maxTracked {
		t.Fatalf("seen map grew to %d, want <= %d", n, ct.maxTracked)
	}
}

func TestSolanaSNSBodyLimitAndKeepAliveDrain(t *testing.T) {
	t.Run("concurrency_cap_and_per_user_coalescing", func(t *testing.T) {
		var sns solanaSNS
		sns.maxInflight = 2
		if !sns.tryStart("u1") {
			t.Fatal("u1 should start")
		}
		if sns.tryStart("u1") {
			t.Fatal("duplicate u1 should coalesce")
		}
		if !sns.tryStart("u2") {
			t.Fatal("u2 should start within cap")
		}
		if sns.tryStart("u3") {
			t.Fatal("u3 should drop when concurrency cap is reached")
		}
		sns.finish("u1")
		if !sns.tryStart("u3") {
			t.Fatal("u3 should start after u1 finishes")
		}
		sns.finish("u2")
		sns.finish("u3")
	})

	t.Run("rejects_oversized_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"s":"ok","result":{"reverse":"` + strings.Repeat("a", (1<<20)+1024) + `"}}`))
		}))
		defer srv.Close()

		res := defaultSolanaSNSResolver{client: srv.Client(), baseURL: srv.URL}
		if _, err := res.ResolvePrimaryName(context.Background(), "addr"); err == nil {
			t.Fatal("expected error decoding >1MiB SNS response")
		}
	})

	t.Run("drains_trailing_bytes_for_keepalive_reuse", func(t *testing.T) {
		var mu sync.Mutex
		addrs := map[string]int{}
		var status atomic.Int32
		status.Store(http.StatusInternalServerError)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			addrs[r.RemoteAddr]++
			mu.Unlock()
			code := int(status.Load())
			w.WriteHeader(code)
			if code != http.StatusOK {
				_, _ = w.Write([]byte("error body with bytes to drain"))
				return
			}
			_, _ = w.Write([]byte(`{"s":"ok","result":{"reverse":"alice"}}` + "   \n"))
		}))
		defer srv.Close()

		res := defaultSolanaSNSResolver{client: srv.Client(), baseURL: srv.URL}
		_, _ = res.ResolvePrimaryName(context.Background(), "addr")
		status.Store(http.StatusOK)
		name, err := res.ResolvePrimaryName(context.Background(), "addr")
		if err != nil || name != "alice.sol" {
			t.Fatalf("ResolvePrimaryName() = (%q, %v), want (alice.sol, nil)", name, err)
		}
		name, err = res.ResolvePrimaryName(context.Background(), "addr")
		if err != nil || name != "alice.sol" {
			t.Fatalf("second ResolvePrimaryName() = (%q, %v), want (alice.sol, nil)", name, err)
		}
		mu.Lock()
		distinctConns := len(addrs)
		mu.Unlock()
		if distinctConns != 1 {
			t.Fatalf("expected 1 reused HTTP/1.1 connection, got %d", distinctConns)
		}
	})
}

func TestActivitySeenCapAndDayReset(t *testing.T) {
	var a activitySeen
	a.cap = 3

	day1 := utcDate(time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC))
	day2 := utcDate(time.Date(2026, 12, 11, 0, 1, 0, 0, time.UTC))

	for _, id := range []string{"u1", "u2", "u3", "u4", "u5"} {
		a.add(day1, id)
	}
	if len(a.seen) != 3 {
		t.Fatalf("len(seen) = %d, want 3", len(a.seen))
	}
	if !a.has(day1, "u1") || !a.has(day1, "u3") {
		t.Fatal("expected first 3 users to be tracked")
	}
	if a.has(day1, "u4") || a.has(day1, "u5") {
		t.Fatal("expected users past cap not to be inserted")
	}

	// UTC midnight advance resets the set.
	a.add(day2, "u4")
	if len(a.seen) != 1 || !a.has(day2, "u4") || a.has(day1, "u1") {
		t.Fatal("expected UTC day advance to reset activitySeen")
	}

	// Earlier day write (straddling midnight) is ignored.
	a.add(day1, "u6")
	if len(a.seen) != 1 || a.has(day1, "u6") {
		t.Fatal("expected earlier day write to be ignored")
	}
}

type stubKeySource struct{}

func (stubKeySource) Signers() []keys.Signer                { return nil }
func (stubKeySource) VerifyKeys() map[string]keys.PublicKey { return nil }

func TestEvictGroupCredentialsAndIdleIssuers(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwkBytes, err := json.Marshal(keys.PublicJWK(pub, "k1", "EdDSA"))
	if err != nil {
		t.Fatal(err)
	}
	var jwk iam.JWK
	if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
		t.Fatal(err)
	}
	staticKey := iam.RemoteApplicationKey{KID: "k1", JWK: &jwk}

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s := &Engine{
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		keys: stubKeySource{},
		cfg: config.Config{
			Issuer:   "https://auth.example.com",
			Resource: config.ResourceConfig{ID: "https://api.example.com"},
		},
		now: clock,
	}
	rs, err := s.newResourceServer()
	if err != nil {
		t.Fatal(err)
	}
	s.resource = rs
	defer func() { _ = s.Close(context.Background()) }()

	// Register two remote applications (static keys) and one client assertion.
	app1 := iam.RemoteApplication{
		Issuer:     "https://app1.example.com",
		Mode:       iam.RemoteApplicationModeStatic,
		PublicKeys: []iam.RemoteApplicationKey{staticKey},
		Enabled:    true,
		UpdatedAt:  now,
	}
	app2 := iam.RemoteApplication{
		Issuer:     "https://app2.example.com",
		Mode:       iam.RemoteApplicationModeStatic,
		PublicKeys: []iam.RemoteApplicationKey{staticKey},
		Enabled:    true,
		UpdatedAt:  now,
	}
	if err := rs.register(context.Background(), app1); err != nil {
		t.Fatal(err)
	}
	if err := rs.register(context.Background(), app2); err != nil {
		t.Fatal(err)
	}

	cv := s.clientAssertionVerifier()
	if err := cv.v.AddIssuer("grp_client_1", []string{s.cfg.Issuer}, verify.IssuerOptions{Keys: []iam.RemoteApplicationKey{staticKey}}); err != nil {
		t.Fatal(err)
	}
	if err := cv.v.AddIssuer("grp_client_2", []string{s.cfg.Issuer}, verify.IssuerOptions{Keys: []iam.RemoteApplicationKey{staticKey}}); err != nil {
		t.Fatal(err)
	}
	cv.mu.Lock()
	cv.registered["grp_client_1"] = registeredIssuer{updatedAt: now, lastUsedAt: now}
	cv.registered["grp_client_2"] = registeredIssuer{updatedAt: now, lastUsedAt: now}
	cv.mu.Unlock()

	// Evict group 1's credentials (app1 + grp_client_1).
	s.evictGroupCredentials([]string{app1.Issuer}, []string{"grp_client_1"})

	if rs.hasRegistered(app1.Issuer) {
		t.Fatal("app1 should have been evicted from resourceServer.registered")
	}
	if !rs.hasRegistered(app2.Issuer) {
		t.Fatal("app2 should still be registered")
	}
	if s.hasClientAssertion("grp_client_1") {
		t.Fatal("grp_client_1 should have been evicted from clientAssertions")
	}
	if !s.hasClientAssertion("grp_client_2") {
		t.Fatal("grp_client_2 should still be registered")
	}

	// Advance clock past registeredIssuerIdleTTL and prune idle entries.
	now = now.Add(registeredIssuerIdleTTL + time.Minute)
	s.pruneStaleIssuers(context.Background())

	if rs.hasRegistered(app2.Issuer) {
		t.Fatal("idle app2 should have been evicted by pruneStaleIssuers")
	}
	if s.hasClientAssertion("grp_client_2") {
		t.Fatal("idle grp_client_2 should have been evicted by pruneStaleIssuers")
	}
}

func TestEngineCloseClosesOIDCProviders(t *testing.T) {
	p := provider.OIDC("example", "https://idp.example.com", "cid", "csec")
	s := &Engine{
		log:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		configuredProviders: []provider.Provider{p},
		providers:           []provider.Provider{p},
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	// Closing again is idempotent.
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}

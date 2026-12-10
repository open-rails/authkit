package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestOIDCProviderCloseStopsDiscoveryCache(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/jwks",
		})
	}))
	defer srv.Close()

	// Warm up runtime and record baseline goroutines.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()

	providers := make([]Provider, 16)
	for i := range providers {
		p := OIDC("test", srv.URL, "cid", "csec", WithHTTPClient(srv.Client()))
		if _, err := p.AuthCodeURL(context.Background(), AuthRequest{State: "s", Nonce: "n", RedirectURI: "https://app.example/cb"}); err != nil {
			t.Fatalf("AuthCodeURL failed: %v", err)
		}
		providers[i] = p
	}

	for _, p := range providers {
		c, ok := p.(interface{ Close() })
		if !ok {
			t.Fatal("OIDC provider does not implement Close()")
		}
		c.Close()
		c.Close() // idempotent
	}

	// Otter cleanup goroutines should exit cleanly after Close().
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= before+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines did not drain after closing OIDC providers: before=%d after=%d", before, runtime.NumGoroutine())
}

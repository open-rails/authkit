package password

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHIBPChecker(t *testing.T) {
	leaked := "SuperLeakedPassword#2026"
	clean := "UniqueUnseenPassphrase#9918"

	leakedSum := sha1.Sum([]byte(leaked))
	leakedHex := strings.ToUpper(hex.EncodeToString(leakedSum[:]))
	leakedPrefix, leakedSuffix := leakedHex[:5], leakedHex[5:]

	var sawPadding bool
	var sawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPadding = r.Header.Get("Add-Padding") == "true"
		sawPath = r.URL.Path
		if r.URL.Path == "/"+leakedPrefix {
			_, _ = w.Write([]byte("00000000000000000000000000000000000:0\r\n" + leakedSuffix + ":3141\r\n"))
			return
		}
		_, _ = w.Write([]byte("00000000000000000000000000000000000:0\r\n"))
	}))
	defer srv.Close()

	checker := NewHIBPChecker(HIBPConfig{BaseURL: srv.URL, Client: srv.Client()})

	hit, err := checker(context.Background(), leaked)
	if err != nil || !hit {
		t.Fatalf("leaked password: hit=%v err=%v, want hit=true err=nil", hit, err)
	}
	if !sawPadding {
		t.Fatal("expected Add-Padding: true header")
	}
	if sawPath != "/"+leakedPrefix {
		t.Fatalf("expected k-anonymity 5-char prefix /%s, got %s", leakedPrefix, sawPath)
	}

	hit, err = checker(context.Background(), clean)
	if err != nil || hit {
		t.Fatalf("clean password: hit=%v err=%v, want hit=false err=nil", hit, err)
	}

	// Upstream 500 returns (false, err) so callers fail open and log a warning.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer down.Close()
	downChecker := NewHIBPChecker(HIBPConfig{BaseURL: down.URL, Client: down.Client()})
	hit, err = downChecker(context.Background(), leaked)
	if err == nil || hit {
		t.Fatalf("upstream 500 should return (false, err): hit=%v err=%v", hit, err)
	}
}

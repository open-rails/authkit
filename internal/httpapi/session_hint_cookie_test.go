package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/open-rails/authkit/internal/config"
)

func TestSessionHintCookieSetAndClear(t *testing.T) {
	cookieMap := func(res *http.Response) map[string]*http.Cookie {
		out := map[string]*http.Cookie{}
		for _, c := range res.Cookies() {
			out[c.Name] = c
		}
		return out
	}

	t.Run("http sets non-HttpOnly authkit_session and clears both variants", func(t *testing.T) {
		s := &Service{cfg: config.Config{FrontendURL: "http://localhost:3000"}}
		req := httptest.NewRequest(http.MethodPost, "http://localhost:3000/auth/v1/token", nil)
		req = req.WithContext(context.WithValue(req.Context(), refreshCookieCtxKey{}, refreshCookiePolicy{}))

		rec := httptest.NewRecorder()
		s.setSessionHintCookie(rec, req)
		got := cookieMap(rec.Result())
		hint, ok := got["authkit_session"]
		if !ok {
			t.Fatal("expected authkit_session cookie")
		}
		if hint.Value != "1" || hint.HttpOnly || hint.Secure || hint.Path != "/" || hint.SameSite != http.SameSiteLaxMode {
			t.Fatalf("unexpected http hint cookie: %+v", hint)
		}
		if hint.MaxAge != int(config.SessionTTL.Seconds()) {
			t.Fatalf("hint MaxAge = %d, want %d", hint.MaxAge, int(config.SessionTTL.Seconds()))
		}

		clearRec := httptest.NewRecorder()
		s.clearSessionHintCookie(clearRec, req)
		cleared := cookieMap(clearRec.Result())
		for _, name := range []string{"authkit_session", "__Host-authkit_session"} {
			c, ok := cleared[name]
			if !ok {
				t.Fatalf("expected %s to be expired", name)
			}
			if c.MaxAge >= 0 || c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("unexpected cleared cookie %s: %+v", name, c)
			}
		}
	})

	t.Run("https sets __Host-authkit_session and expires stale http variant when present", func(t *testing.T) {
		s := &Service{cfg: config.Config{FrontendURL: "https://app.example.com"}}
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com/auth/v1/token", nil)
		req.AddCookie(&http.Cookie{Name: "authkit_session", Value: "1"})
		req = req.WithContext(context.WithValue(req.Context(), refreshCookieCtxKey{}, refreshCookiePolicy{}))

		rec := httptest.NewRecorder()
		s.setSessionHintCookie(rec, req)
		got := cookieMap(rec.Result())
		hint, ok := got["__Host-authkit_session"]
		if !ok {
			t.Fatal("expected __Host-authkit_session cookie")
		}
		if hint.Value != "1" || hint.HttpOnly || !hint.Secure || hint.Path != "/" || hint.SameSite != http.SameSiteLaxMode {
			t.Fatalf("unexpected https hint cookie: %+v", hint)
		}
		old, ok := got["authkit_session"]
		if !ok || old.MaxAge >= 0 || old.HttpOnly {
			t.Fatalf("expected stale http authkit_session to be expired non-HttpOnly, got %+v", old)
		}
	})

	t.Run("clearPresentSessionHintCookie only expires when carried on cookie mount", func(t *testing.T) {
		s := &Service{cfg: config.Config{FrontendURL: "http://localhost:3000"}}

		// Absent hint cookie emits nothing.
		absentReq := httptest.NewRequest(http.MethodPost, "http://localhost:3000/auth/v1/token", nil)
		absentReq = absentReq.WithContext(context.WithValue(absentReq.Context(), refreshCookieCtxKey{}, refreshCookiePolicy{}))
		absentRec := httptest.NewRecorder()
		s.clearPresentSessionHintCookie(absentRec, absentReq)
		if len(absentRec.Result().Cookies()) != 0 {
			t.Fatalf("expected no Set-Cookie when hint absent, got %+v", absentRec.Result().Cookies())
		}

		// Present hint cookie is expired on cookie mount.
		presentReq := httptest.NewRequest(http.MethodPost, "http://localhost:3000/auth/v1/token", nil)
		presentReq.AddCookie(&http.Cookie{Name: "authkit_session", Value: "1"})
		presentReq = presentReq.WithContext(context.WithValue(presentReq.Context(), refreshCookieCtxKey{}, refreshCookiePolicy{}))
		presentRec := httptest.NewRecorder()
		s.clearPresentSessionHintCookie(presentRec, presentReq)
		cleared := cookieMap(presentRec.Result())
		if c, ok := cleared["authkit_session"]; !ok || c.MaxAge >= 0 || c.HttpOnly {
			t.Fatalf("expected stale authkit_session to be expired non-HttpOnly, got %+v", c)
		}

		// Non-cookie mount emits nothing even when cookie is carried.
		nonCookieReq := httptest.NewRequest(http.MethodPost, "http://localhost:3000/auth/v1/token", nil)
		nonCookieReq.AddCookie(&http.Cookie{Name: "authkit_session", Value: "1"})
		nonCookieRec := httptest.NewRecorder()
		s.clearPresentSessionHintCookie(nonCookieRec, nonCookieReq)
		if len(nonCookieRec.Result().Cookies()) != 0 {
			t.Fatalf("expected no Set-Cookie on non-cookie mount, got %+v", nonCookieRec.Result().Cookies())
		}
	})
}

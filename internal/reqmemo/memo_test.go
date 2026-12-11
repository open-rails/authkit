package reqmemo

import (
	"testing"
	"time"
)

func TestMemoExpiresAndInvalidates(t *testing.T) {
	m := New()
	m.SetSession(SessionCheck{UserID: "u1", SessionID: "s1", Usable: true, SignedIn: true})
	m.SetMFA("u1", false)

	if _, ok := m.Session("u1", "s1", ""); !ok {
		t.Fatal("expected fresh session memo hit")
	}
	if _, ok := m.MFA("u1"); !ok {
		t.Fatal("expected fresh MFA memo hit")
	}

	// Simulate an entry older than MaxAge (e.g. long-lived SSE stream tick).
	m.mu.Lock()
	m.sessionAt = time.Now().Add(-MaxAge - 10*time.Millisecond)
	m.mfaAt = time.Now().Add(-MaxAge - 10*time.Millisecond)
	m.mu.Unlock()

	if _, ok := m.Session("u1", "s1", ""); ok {
		t.Fatal("expected expired session memo miss")
	}
	if _, _, _, ok := m.Contact("u1"); ok {
		t.Fatal("expected expired contact memo miss")
	}
	if _, ok := m.MFA("u1"); ok {
		t.Fatal("expected expired MFA memo miss")
	}

	m.SetSession(SessionCheck{UserID: "u1", SessionID: "s1", Usable: true, SignedIn: true})
	m.SetMFA("u1", true)
	m.Invalidate()

	if _, ok := m.Session("u1", "s1", ""); ok {
		t.Fatal("expected invalidated session memo miss")
	}
	if _, ok := m.MFA("u1"); ok {
		t.Fatal("expected invalidated MFA memo miss")
	}
}

package reqmemo

import (
	"testing"
	"time"
)

func TestMemoExpiresAndInvalidates(t *testing.T) {
	m := New()
	m.SetSession(SessionCheck{UserID: "u1", SessionID: "s1", Usable: true, SignedIn: true})
	m.SetMFA("u1", false)
	m.SetMFAEnrolled("u1", true)
	m.SetGrants("user", "u1", "g1", []string{"app:read"}, nil, "app:admin")
	m.SetGroup("g1", "app", "t1", true)

	if _, ok := m.Session("u1", "s1", ""); !ok {
		t.Fatal("expected fresh session memo hit")
	}
	if _, ok := m.MFA("u1"); !ok {
		t.Fatal("expected fresh MFA memo hit")
	}

	if _, ok := m.MFAEnrolled("u1"); !ok {
		t.Fatal("expected fresh MFAEnrolled memo hit")
	}
	if _, ok := m.Grants("user", "u1", "g1", false); !ok {
		t.Fatal("expected fresh Grants memo hit")
	}
	if _, _, _, ok := m.Group("g1"); !ok {
		t.Fatal("expected fresh Group memo hit")
	}

	// Simulate an entry older than MaxAge (e.g. long-lived SSE stream tick).
	stale := time.Now().Add(-MaxAge - 10*time.Millisecond)
	m.mu.Lock()
	m.sessionAt, m.mfaAt, m.mfaEnrolled.at = stale, stale, stale
	for k, e := range m.grants {
		e.at = stale
		m.grants[k] = e
	}
	for id, e := range m.groups {
		e.at = stale
		m.groups[id] = e
	}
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
	if _, ok := m.MFAEnrolled("u1"); ok {
		t.Fatal("expected expired MFAEnrolled memo miss")
	}
	if _, ok := m.Grants("user", "u1", "g1", false); ok {
		t.Fatal("expected expired Grants memo miss")
	}
	if _, _, _, ok := m.Group("g1"); ok {
		t.Fatal("expected expired Group memo miss")
	}

	m.SetSession(SessionCheck{UserID: "u1", SessionID: "s1", Usable: true, SignedIn: true})
	m.SetMFA("u1", true)
	m.SetMFAEnrolled("u1", true)
	m.SetGrants("user", "u1", "g1", []string{"app:read", "root:read"}, []string{"app:read"}, "app:admin")
	m.SetGroup("g1", "app", "t1", true)

	if enrolled, ok := m.MFAEnrolled("u1"); !ok || !enrolled {
		t.Fatalf("expected fresh MFAEnrolled hit, got (%v, %v)", enrolled, ok)
	}
	if eff, role, ok := m.GrantsWithRole("user", "u1", "g1", false); !ok || len(eff) != 2 || role != "app:admin" {
		t.Fatalf("expected effective grants+role hit, got (%v, %q, %v)", eff, role, ok)
	}
	if dir, ok := m.Grants("user", "u1", "g1", true); !ok || len(dir) != 1 || dir[0] != "app:read" {
		t.Fatalf("expected direct grants hit, got (%v, %v)", dir, ok)
	}
	if persona, tenant, found, ok := m.Group("g1"); !ok || !found || persona != "app" || tenant != "t1" {
		t.Fatalf("expected group hit, got (%q, %q, %v, %v)", persona, tenant, found, ok)
	}

	m.Invalidate()

	if _, ok := m.Session("u1", "s1", ""); ok {
		t.Fatal("expected invalidated session memo miss")
	}
	if _, ok := m.MFA("u1"); ok {
		t.Fatal("expected invalidated MFA memo miss")
	}
	if _, ok := m.MFAEnrolled("u1"); ok {
		t.Fatal("expected invalidated MFAEnrolled memo miss")
	}
	if _, ok := m.Grants("user", "u1", "g1", false); ok {
		t.Fatal("expected invalidated Grants memo miss")
	}
	if _, _, _, ok := m.Group("g1"); ok {
		t.Fatal("expected invalidated Group memo miss")
	}
}

// Package reqmemo holds per-request memoized authority reads shared across
// request verification, session liveness, and permission checks on the same
// request. Mutations and explicit live rechecks (CheckCredential,
// ResolveTenantActor) never consult a Memo.
package reqmemo

import (
	"context"
	"slices"
	"sync"
	"time"
)

// MaxAge bounds how long a per-request memo entry may be reused. Normal
// synchronous HTTP request chains (Authenticate -> Can -> Can) complete well
// within this window, while long-lived streams (SSE/WebSocket) that retain a
// Verified credential across ticks always re-check session revocation and MFA
// policy live against storage.
const MaxAge = 250 * time.Millisecond

type key struct{}

type contactLookupKey struct{}

// ContactLookup resolves basic account contact fields when a request's session
// check did not populate them (e.g., foreign-audience tokens without a native
// session lookup).
type ContactLookup func(ctx context.Context, userID string) (email *string, emailVerified bool, username string, ok bool)

// WithContactLookup attaches a fallback contact resolver to ctx.
func WithContactLookup(ctx context.Context, fn ContactLookup) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, contactLookupKey{}, fn)
}

// LookupContact invokes any fallback contact resolver attached to ctx.
func LookupContact(ctx context.Context, userID string) (email *string, emailVerified bool, username string, ok bool) {
	if ctx == nil {
		return nil, false, "", false
	}
	fn, _ := ctx.Value(contactLookupKey{}).(ContactLookup)
	if fn == nil {
		return nil, false, "", false
	}
	return fn(ctx, userID)
}

// SessionCheck caches one AccountSessionLive probe within a single request,
// including basic contact fields read from the same users PK lookup.
type SessionCheck struct {
	UserID        string
	SessionID     string
	DeviceKeyID   string
	TenantID      string
	Usable        bool
	SignedIn      bool
	Email         *string
	EmailVerified bool
	Username      string
}

// MFACheck caches one userRequiresMFA result within a single request.
type MFACheck struct {
	UserID   string
	Required bool
}

type mfaEnrolledCheck struct {
	userID   string
	enrolled bool
	at       time.Time
}

type grantsKey struct {
	subjectKind string
	subjectID   string
	groupID     string
}

type grantsEntry struct {
	effective  []string
	direct     []string
	directRole string
	at         time.Time
}

type groupEntry struct {
	persona  string
	tenantID string
	found    bool
	at       time.Time
}

// Memo is a concurrency-safe per-request cache of liveness, group metadata,
// resolved grants, and MFA-policy reads.
type Memo struct {
	mu          sync.Mutex
	session     *SessionCheck
	sessionAt   time.Time
	mfa         *MFACheck
	mfaAt       time.Time
	mfaEnrolled *mfaEnrolledCheck
	grants      map[grantsKey]grantsEntry
	groups      map[string]groupEntry
}

// New returns an empty per-request memo.
func New() *Memo { return &Memo{} }

// With attaches m to ctx. A nil m returns ctx unchanged.
func With(ctx context.Context, m *Memo) context.Context {
	if m == nil {
		return ctx
	}
	return context.WithValue(ctx, key{}, m)
}

// Without strips any request memo from ctx so live rechecks always hit storage.
func Without(ctx context.Context) context.Context {
	return context.WithValue(ctx, key{}, (*Memo)(nil))
}

// From returns the per-request memo attached to ctx, or nil.
func From(ctx context.Context) *Memo {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(key{}).(*Memo)
	return m
}

// SetSession stores a completed account+session liveness check on m.
func (m *Memo) SetSession(c SessionCheck) {
	if m == nil {
		return
	}
	cp := c
	if c.Email != nil {
		v := *c.Email
		cp.Email = &v
	}
	now := time.Now()
	m.mu.Lock()
	m.session = &cp
	m.sessionAt = now
	m.mu.Unlock()
}

// Session returns a fresh memoized liveness check matching (userID, sessionID, deviceKeyID).
func (m *Memo) Session(userID, sessionID, deviceKeyID string) (SessionCheck, bool) {
	if m == nil {
		return SessionCheck{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == nil || time.Since(m.sessionAt) > MaxAge || m.session.UserID != userID || m.session.SessionID != sessionID || m.session.DeviceKeyID != deviceKeyID {
		return SessionCheck{}, false
	}
	return *m.session, true
}

// Contact returns memoized contact fields for userID from a fresh live session probe.
func (m *Memo) Contact(userID string) (email *string, emailVerified bool, username string, ok bool) {
	if m == nil {
		return nil, false, "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == nil || time.Since(m.sessionAt) > MaxAge || m.session.UserID != userID || !m.session.Usable {
		return nil, false, "", false
	}
	return m.session.Email, m.session.EmailVerified, m.session.Username, true
}

// SetMFA stores a completed userRequiresMFA check for userID on m.
func (m *Memo) SetMFA(userID string, required bool) {
	if m == nil {
		return
	}
	now := time.Now()
	m.mu.Lock()
	m.mfa = &MFACheck{UserID: userID, Required: required}
	m.mfaAt = now
	m.mu.Unlock()
}

// MFA returns a fresh memoized userRequiresMFA result for userID.
func (m *Memo) MFA(userID string) (bool, bool) {
	if m == nil {
		return false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mfa == nil || time.Since(m.mfaAt) > MaxAge || m.mfa.UserID != userID {
		return false, false
	}
	return m.mfa.Required, true
}

// SetMFAEnrolled stores a completed policyMFAEnrolled check for userID on m.
func (m *Memo) SetMFAEnrolled(userID string, enrolled bool) {
	if m == nil {
		return
	}
	now := time.Now()
	m.mu.Lock()
	m.mfaEnrolled = &mfaEnrolledCheck{userID: userID, enrolled: enrolled, at: now}
	m.mu.Unlock()
}

// MFAEnrolled returns a fresh memoized policyMFAEnrolled result for userID.
func (m *Memo) MFAEnrolled(userID string) (bool, bool) {
	if m == nil {
		return false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mfaEnrolled == nil || time.Since(m.mfaEnrolled.at) > MaxAge || m.mfaEnrolled.userID != userID {
		return false, false
	}
	return m.mfaEnrolled.enrolled, true
}

// SetGrants stores resolved effective and direct grants plus any direct role
// for (subject, groupID) on m.
func (m *Memo) SetGrants(subjectKind, subjectID, groupID string, effective, direct []string, directRole string) {
	if m == nil || groupID == "" {
		return
	}
	entry := grantsEntry{
		effective:  slices.Clone(effective),
		direct:     slices.Clone(direct),
		directRole: directRole,
		at:         time.Now(),
	}
	k := grantsKey{subjectKind: subjectKind, subjectID: subjectID, groupID: groupID}
	m.mu.Lock()
	if m.grants == nil {
		m.grants = make(map[grantsKey]grantsEntry)
	}
	m.grants[k] = entry
	m.mu.Unlock()
}

// GrantsWithRole returns fresh memoized effective or direct grants and any
// direct role for (subject, groupID).
func (m *Memo) GrantsWithRole(subjectKind, subjectID, groupID string, direct bool) ([]string, string, bool) {
	if m == nil || groupID == "" {
		return nil, "", false
	}
	k := grantsKey{subjectKind: subjectKind, subjectID: subjectID, groupID: groupID}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.grants[k]
	if !ok || time.Since(e.at) > MaxAge {
		return nil, "", false
	}
	if direct {
		return slices.Clone(e.direct), e.directRole, true
	}
	return slices.Clone(e.effective), e.directRole, true
}

// Grants returns fresh memoized effective or direct grants for (subject, groupID).
func (m *Memo) Grants(subjectKind, subjectID, groupID string, direct bool) ([]string, bool) {
	grants, _, ok := m.GrantsWithRole(subjectKind, subjectID, groupID, direct)
	return grants, ok
}

// SetGroup stores resolved live group metadata (or not-found) for groupID on m.
func (m *Memo) SetGroup(groupID, persona, tenantID string, found bool) {
	if m == nil || groupID == "" {
		return
	}
	entry := groupEntry{persona: persona, tenantID: tenantID, found: found, at: time.Now()}
	m.mu.Lock()
	if m.groups == nil {
		m.groups = make(map[string]groupEntry)
	}
	m.groups[groupID] = entry
	m.mu.Unlock()
}

// Group returns fresh memoized live group metadata for groupID.
func (m *Memo) Group(groupID string) (persona, tenantID string, found, ok bool) {
	if m == nil || groupID == "" {
		return "", "", false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.groups[groupID]
	if !ok || time.Since(e.at) > MaxAge {
		return "", "", false, false
	}
	return e.persona, e.tenantID, e.found, true
}

// Invalidate clears any memoized entries so subsequent checks hit storage live.
func (m *Memo) Invalidate() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.session = nil
	m.sessionAt = time.Time{}
	m.mfa = nil
	m.mfaAt = time.Time{}
	m.mfaEnrolled = nil
	m.grants = nil
	m.groups = nil
	m.mu.Unlock()
}

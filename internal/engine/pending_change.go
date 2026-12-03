package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/secret"
)

// pendingChangeKind is what a verification code proves an address for: a
// pending sign-up, an account's own address, or a contact change. Codes live
// in verification challenges; only a pending sign-up keeps a record of its
// own, which holds its address until it is proven. Its username is held by a
// name claim (holdName).
type pendingChangeKind string

const (
	kindVerifyEmail   pendingChangeKind = "verify_email"
	kindVerifyPhone   pendingChangeKind = "verify_phone"
	kindRegisterEmail pendingChangeKind = "register_email"
	kindRegisterPhone pendingChangeKind = "register_phone"
	kindChangeEmail   pendingChangeKind = "change_email"
	kindChangePhone   pendingChangeKind = "change_phone"
)

// One pending sign-up per address, keyed by it (the user does not exist yet).
const keyPendingChange = "pending_change:rec:" // +<kind>:<target> -> pendingChange JSON

// pendingChange is a pending sign-up (register kinds), or a contact change a
// challenge proved (change kinds: UserID, Version, Target) on its way to its
// finalizer. Target is the email or phone being registered or changed to.
// UserID is the account: a change's own, or the one a sign-up becomes, which
// owns the hold on its username.
type pendingChange struct {
	Version            int64  `json:"version,omitempty"`
	ID                 string `json:"id"`
	AccountInviteToken string `json:"account_invite_token,omitempty"`
	expected           []byte
	Kind               pendingChangeKind `json:"kind"`
	Target             string            `json:"target"`
	UserID             string            `json:"user_id,omitempty"`
	Username           string            `json:"username,omitempty"`
	PasswordHash       string            `json:"password_hash,omitempty"`
	PreferredLanguage  string            `json:"preferred_language,omitempty"`
	// Agreements a pending sign-up accepted, recorded when it is proven.
	Agreements []iam.AgreementRef `json:"agreements,omitempty"`
}

func (k pendingChangeKind) isRegister() bool {
	return k == kindRegisterEmail || k == kindRegisterPhone
}

func (k pendingChangeKind) isChange() bool {
	return k == kindChangeEmail || k == kindChangePhone
}

func (k pendingChangeKind) isEmail() bool {
	return k == kindRegisterEmail || k == kindChangeEmail || k == kindVerifyEmail
}

func (k pendingChangeKind) defaultTTL() time.Duration {
	if k.isEmail() {
		return defaultEmailVerificationTTL
	}
	return defaultPhoneVerificationTTL
}

// normalizePendingTarget canonicalizes the target the same way the rest of the
// service does, so lookups by target are stable.
func normalizePendingTarget(kind pendingChangeKind, target string) string {
	if kind.isEmail() {
		return contact.NormalizeEmail(target)
	}
	return contact.NormalizePhone(target)
}

func pendingChangeKey(kind pendingChangeKind, id string) string {
	return keyPendingChange + string(kind) + ":" + id
}

func (rec pendingChange) key() string { return pendingChangeKey(rec.Kind, rec.Target) }

// storePendingChange writes a pending sign-up under its address, holding its
// username for as long, and returns it. A prior record on the address is
// cleared first, and with it the codes sent for it and its hold. A name held
// otherwise is ErrUsernameInUse, and nothing is stored.
func (s *Engine) storePendingChange(ctx context.Context, rec pendingChange, ttl time.Duration) (pendingChange, error) {
	if !s.useEphemeralStore() {
		return rec, fmt.Errorf("ephemeral store not configured")
	}
	if !rec.Kind.isRegister() {
		return rec, fmt.Errorf("pending change of kind %s is not stored", rec.Kind)
	}
	rec.ID = secret.Token(16)
	rec.AccountInviteToken = accountRegistrationInviteTokenFromContext(ctx)
	rec.Agreements = registrationAgreementsFromContext(ctx)
	rec.Target = normalizePendingTarget(rec.Kind, rec.Target)
	if ttl <= 0 {
		ttl = rec.Kind.defaultTTL()
	}
	key := rec.key()
	if err := s.deletePendingChange(ctx, key); err != nil {
		return rec, err
	}
	id, err := newUUIDV7String()
	if err != nil {
		return rec, err
	}
	rec.UserID = id
	if err := s.holdPendingName(ctx, rec, ttl); err != nil {
		return rec, err
	}
	raw, err := json.Marshal(rec)
	if err == nil {
		err = s.ephemeral.Set(ctx, key, raw, ttl)
	}
	if err != nil {
		if rerr := s.releasePendingName(ctx, rec); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return rec, err
	}
	rec.expected = raw
	return rec, nil
}

// holdPendingName holds rec's username for ttl. A record stored before
// sign-ups held their names has no UserID and holds none.
func (s *Engine) holdPendingName(ctx context.Context, rec pendingChange, ttl time.Duration) error {
	if rec.Username == "" || rec.UserID == "" {
		return nil
	}
	return s.holdName(ctx, rec.Username, rec.UserID, s.namingNow().Add(ttl))
}

func (s *Engine) releasePendingName(ctx context.Context, rec pendingChange) error {
	if rec.Username == "" || rec.UserID == "" {
		return nil
	}
	return s.releaseName(ctx, rec.Username, rec.UserID)
}

// renewPendingChange gives rec and its name's hold a fresh lifetime, keeping
// the codes already sent for it good, and reports whether rec is still the
// record stored. One whose name has lapsed to another claim is dropped.
func (s *Engine) renewPendingChange(ctx context.Context, rec pendingChange) (bool, error) {
	ttl := rec.Kind.defaultTTL()
	if ok, err := s.ephemeral.Swap(ctx, rec.key(), rec.expected, rec.expected, ttl); err != nil || !ok {
		return false, err
	}
	err := s.holdPendingName(ctx, rec, ttl)
	if errors.Is(err, iam.ErrUsernameInUse) {
		return false, s.deletePendingChange(ctx, rec.key())
	}
	return err == nil, err
}

func (s *Engine) loadPendingChange(ctx context.Context, key string) (pendingChange, bool, error) {
	var rec pendingChange
	raw, ok, err := s.ephemReadJSON(ctx, key, &rec)
	rec.expected = raw
	return rec, ok && rec.ID != "", err
}

// findPendingChangeByTarget loads a register-kind record and asserts it really
// is the one issued for this target.
// findPendingChangeByTarget is the lookup-only form: a store failure reads as
// "not found". Confirm paths use pendingChangeByTarget so a backend failure is
// never counted as a bad guess (ak#324).
func (s *Engine) findPendingChangeByTarget(ctx context.Context, kind pendingChangeKind, target string) (pendingChange, bool) {
	rec, ok, _ := s.pendingChangeByTarget(ctx, kind, target)
	return rec, ok
}

func (s *Engine) pendingChangeByTarget(ctx context.Context, kind pendingChangeKind, target string) (pendingChange, bool, error) {
	target = normalizePendingTarget(kind, target)
	if !kind.isRegister() || target == "" {
		return pendingChange{}, false, nil
	}
	rec, ok, err := s.loadPendingChange(ctx, pendingChangeKey(kind, target))
	if err != nil {
		return pendingChange{}, false, err
	}
	if !ok || rec.Kind != kind || rec.Target != target {
		return pendingChange{}, false, nil
	}
	return rec, true, nil
}

// pendingChangeTargetTaken reports whether a register-kind pending change is
// holding the given email/phone target.
func (s *Engine) pendingChangeTargetTaken(ctx context.Context, kind pendingChangeKind, target string) bool {
	_, ok := s.findPendingChangeByTarget(ctx, kind, target)
	return ok
}

// claimPendingChange spends rec. Its name stays held: the account it becomes
// takes the hold over.
func (s *Engine) claimPendingChange(ctx context.Context, rec pendingChange) error {
	return s.claimProof(ctx, rec.key(), rec.expected)
}

// deletePendingChange drops the pending sign-up at key and frees its name.
func (s *Engine) deletePendingChange(ctx context.Context, key string) error {
	rec, ok, err := s.loadPendingChange(ctx, key)
	if err != nil || !ok {
		return err
	}
	if err := s.claimPendingChange(ctx, rec); errors.Is(err, authflow.ErrProofUnverifiable) {
		return nil // spent meanwhile; its spender owns the hold
	} else if err != nil {
		return err
	}
	return s.releasePendingName(ctx, rec)
}

func (s *Engine) deletePendingChangeByTarget(ctx context.Context, kind pendingChangeKind, target string) error {
	if !s.useEphemeralStore() || !kind.isRegister() {
		return nil
	}
	return s.deletePendingChange(ctx, pendingChangeKey(kind, normalizePendingTarget(kind, target)))
}

// finalizePendingChange dispatches a proven contact change to its finalizer
// and returns the affected user's ID.
func (s *Engine) finalizePendingChange(ctx context.Context, rec pendingChange, keepSessionID *string) (string, error) {
	switch rec.Kind {
	case kindChangeEmail:
		return s.finalizeChangeEmail(ctx, rec, keepSessionID)
	case kindChangePhone:
		return s.finalizeChangePhone(ctx, rec, keepSessionID)
	default:
		return "", fmt.Errorf("unknown pending change kind: %s", rec.Kind)
	}
}

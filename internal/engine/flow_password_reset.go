package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/password"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/internal/secret"
)

// RequestPasswordReset creates a password reset token and dispatches a reset link via email.
// Returns nil for unknown emails to prevent user enumeration (202-like behavior).
func (s *Engine) RequestPasswordReset(ctx context.Context, email string, ttl time.Duration, ip *string, ua *string) error {
	// Refused before the lookup, so the answer never depends on the account.
	if s.email == nil {
		return errEmailNotConfigured
	}
	// Past the address's quota nothing is sent, answered alike.
	if !s.admitCode(ctx, ratelimit.RLPasswordResetRequestIdentifier, email) {
		return nil
	}
	u, err := s.getUserByEmail(ctx, email)
	if err != nil || u == nil {
		return nil
	}
	return s.emailPasswordReset(ctx, u, email, ttl, ip, ua)
}

func (s *Engine) emailPasswordReset(ctx context.Context, u *db.User, email string, ttl time.Duration, ip *string, ua *string) error {
	if err := s.ensureUserAccess(ctx, u); err != nil {
		return resetGateError(err)
	}
	if ttl <= 0 {
		ttl = time.Hour
	}

	token := secret.Token(32)
	hash := secret.Hash(token)
	if err := s.storePasswordReset(ctx, hash, u.ID, "email", email, ttl); err != nil {
		// Internal error, but do not reveal anything about whether user exists.
		return err
	}

	if u.Email == nil {
		return nil
	}
	if s.email == nil {
		return nil
	}

	if err := s.sendEmail(ctx, *u.Email, note{kind: iam.MessagePasswordReset, userID: u.ID, username: deref(u.Username),
		lang: s.userLanguage(ctx, u.ID), link: s.emailPasswordResetURL(token), expires: time.Now().Add(ttl)}); err != nil {
		return err
	}

	s.logPasswordRecovery(ctx, u.ID, "email", "", ip, ua)

	return nil
}

// RequestPasswordResetByUsername sends the reset link to the account's proven
// email address, or else its proven phone: a public name must not send a link
// to an address nobody confirmed. Past the sender check every answer is alike.
func (s *Engine) RequestPasswordResetByUsername(ctx context.Context, username string, ttl time.Duration, ip *string, ua *string) error {
	if !s.EmailAvailable() && !s.SMSAvailable() {
		return errmodel.ErrEmailUnavailable
	}
	u, err := s.getUserByUsername(ctx, username)
	if err != nil || u == nil {
		return nil
	}
	// A quota of its own: a public name must not spend its owner's.
	if !s.admitCode(ctx, ratelimit.RLPasswordResetRequestUsername, u.ID) {
		return nil
	}
	email, phone := deref(u.Email), deref(u.PhoneNumber)
	switch {
	case email != "" && u.EmailVerified && s.EmailAvailable():
		err = s.emailPasswordReset(ctx, u, email, ttl, ip, ua)
	case phone != "" && u.PhoneVerified && s.SMSAvailable():
		err = s.textPasswordReset(ctx, u, phone, ttl, ip, ua)
	}
	if err != nil {
		s.log.WarnContext(ctx, "authkit: password reset by username not sent", "user_id", u.ID, "error", err)
	}
	return nil
}

// ConfirmPasswordReset verifies token and sets a new password.
func (s *Engine) ConfirmPasswordReset(ctx context.Context, token, newPassword string) (string, error) {
	tokenHash := secret.Hash(token)
	var err error
	ctx, err = s.proofContext(ctx, "password-reset", tokenHash)
	if err != nil {
		return "", err
	}
	key := keyPasswordReset + tokenHash
	var rt passwordResetData
	raw, ok, err := s.ephemReadJSON(ctx, key, &rt)
	if err != nil {
		return "", err
	}
	if !ok || rt.Version <= 0 || strings.TrimSpace(rt.UserID) == "" {
		return "", authflow.ErrProofUnverifiable
	}
	// Validate account access and the new password (and hash it) before
	// claiming the reset token, so a password policy failure or temporary
	// hashing overload does not destroy the user's reset link.
	u, err := s.getUserByID(ctx, rt.UserID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && u == nil) {
		return "", authflow.ErrProofMismatch
	}
	if err != nil {
		return "", err
	}
	if err := s.ensureUserAccess(ctx, u); err != nil {
		return "", err
	}
	identifiers, err := s.passwordIdentifiers(ctx, rt.UserID)
	if err != nil {
		return "", err
	}
	if err := s.ValidatePasswordContext(ctx, newPassword, identifiers...); err != nil {
		return "", err
	}
	if err := s.rejectReusedPassword(ctx, rt.UserID, newPassword); err != nil {
		return "", err
	}
	phc, err := password.HashArgon2id(ctx, newPassword)
	if err != nil {
		return "", err
	}
	if err := s.claimProof(ctx, key, raw); err != nil {
		return "", err
	}
	var proven []revokedSession
	err = s.mutateCredentials(ctx, rt.UserID, nil, authflow.SessionRevokeReasonPasswordChange, func(tx pgx.Tx, q *db.Queries, account db.UserCredentialVersionForUpdateRow) error {
		if account.DeletedAt != nil || banInForce(account.Banned, account.BannedUntil, time.Now()) {
			return errmodel.ErrUserBanned
		}
		c := account.Email
		if rt.Channel == "sms" {
			c = account.PhoneNumber
		}
		if rt.Version <= 0 || rt.Version != account.CredentialVersion || (rt.Channel != "email" && rt.Channel != "sms") || c == nil || *c != rt.Contact {
			return authflow.ErrProofMismatch
		}
		// A completed reset proves the reset channel (ak#393).
		if proven, err = s.retirePreProofCredentials(ctx, tx, iam.UserIdentity(rt.UserID), rt.UserID, proofOn(rt.Channel), nil); err != nil {
			return err
		}
		if rt.Channel == "email" {
			err = q.UserSetEmailVerified(ctx, db.UserSetEmailVerifiedParams{ID: rt.UserID, EmailVerified: true})
		} else {
			err = q.UserSetPhoneVerifiedByIDAndPhone(ctx, db.UserSetPhoneVerifiedByIDAndPhoneParams{ID: rt.UserID, PhoneNumber: c})
		}
		if err != nil {
			return err
		}
		return q.UserPasswordUpsert(ctx, db.UserPasswordUpsertParams{UserID: rt.UserID, PasswordHash: phc, HashAlgo: "argon2id"})
	})
	if err != nil {
		return "", err
	}
	s.logRevokedSessions(ctx, rt.UserID, proven, string(authflow.SessionRevokeReasonContactProven))
	s.logPasswordChanged(ctx, rt.UserID, "", nil, nil)
	s.notifyUser(ctx, rt.UserID, note{kind: iam.MessagePasswordChanged})
	return rt.UserID, nil
}

// resetGateError maps the account gate for a reset REQUEST: a banned or
// deleted account gets the same silent 202 as an unknown address (no token,
// no message); only a lookup failure is surfaced.
func resetGateError(err error) error {
	if errors.Is(err, errmodel.ErrUserBanned) {
		return nil
	}
	return err
}

// --- Phone Password Reset (for phone+password users) ---

// RequestPhonePasswordReset creates a password reset token and sends a reset link via SMS.
// Always returns nil for unknown phone numbers to prevent user enumeration (202-like behavior).
func (s *Engine) RequestPhonePasswordReset(ctx context.Context, phone string, ttl time.Duration, ip *string, ua *string) error {
	if s.sms == nil {
		return errSMSNotConfigured
	}
	if !s.admitCode(ctx, ratelimit.RLPasswordResetRequestIdentifier, phone) {
		return nil
	}
	u, err := s.getUserByPhone(ctx, phone)
	if err != nil || u == nil {
		return nil // Don't reveal if phone exists
	}
	return s.textPasswordReset(ctx, u, phone, ttl, ip, ua)
}

func (s *Engine) textPasswordReset(ctx context.Context, u *db.User, phone string, ttl time.Duration, ip *string, ua *string) error {
	if err := s.ensureUserAccess(ctx, u); err != nil {
		return resetGateError(err)
	}

	if ttl <= 0 {
		ttl = time.Hour
	}

	token := secret.Token(32)
	hash := secret.Hash(token)
	if err := s.storePasswordReset(ctx, hash, u.ID, "sms", contact.NormalizePhone(phone), ttl); err != nil {
		return err
	}

	if s.sms == nil {
		return nil
	}

	if err := s.sendSMS(ctx, deref(u.PhoneNumber), note{kind: iam.MessagePasswordReset, userID: u.ID, username: deref(u.Username),
		lang: s.userLanguage(ctx, u.ID), link: s.phonePasswordResetURL(token), expires: time.Now().Add(ttl)}); err != nil {
		_ = s.ephemDel(ctx, keyPasswordReset+hash)
		if withheld(err) {
			return nil
		}
		return err
	}

	s.logPasswordRecovery(ctx, u.ID, "sms", "", ip, ua)

	return nil
}

// notifyAccountExists tells the owner of an email address or phone number
// that someone tried to register it, or to move another account onto it,
// with a reset link. The attempt is answered as if the address were free, so
// only the owner learns it is taken. A holder that cannot sign in (a pending
// sign-up, a deleted or banned account) gets nothing.
func (s *Engine) notifyAccountExists(ctx context.Context, channel, target string) error {
	var (
		u   *db.User
		err error
	)
	if channel == "email" {
		u, err = s.getUserByEmail(ctx, target)
	} else {
		u, err = s.getUserByPhone(ctx, target)
	}
	if err != nil || u == nil || s.ensureUserAccess(ctx, u) != nil {
		return nil
	}
	stored := deref(u.Email)
	if channel != "email" {
		stored = deref(u.PhoneNumber)
	}
	if stored == "" {
		return nil
	}
	token := secret.Token(32)
	if err := s.storePasswordReset(ctx, secret.Hash(token), u.ID, channel, stored, time.Hour); err != nil {
		return err
	}
	n := note{kind: iam.MessageAccountExists, userID: u.ID, username: deref(u.Username), lang: s.userLanguage(ctx, u.ID), expires: time.Now().Add(time.Hour)}
	if channel == "email" {
		if s.email == nil {
			return nil
		}
		n.link = s.emailPasswordResetURL(token)
		return s.sendEmail(ctx, stored, n)
	}
	if s.sms == nil {
		return nil
	}
	// A text its quota withholds is answered as a free number's code is.
	n.link = s.phonePasswordResetURL(token)
	if err := s.sendSMS(ctx, stored, n); !withheld(err) {
		return err
	}
	return nil
}

package engine

import (
	"context"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
)

// issuePendingRegistration holds target and username for a sign-up pending its
// proof and sends the first code, answering its challenge. A name held
// meanwhile is ErrUsernameInUse.
func (s *Engine) issuePendingRegistration(ctx context.Context, kind pendingChangeKind, target, username, passwordHash, preferredLanguage string) (string, error) {
	allowed, err := s.registrationAdmitted(ctx)
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", errmodel.ErrRegistrationDisabled
	}
	language, err := authflow.NormalizePreferredLanguage(preferredLanguage)
	if err != nil {
		return "", err
	}
	rec, err := s.storePendingChange(ctx, pendingChange{
		Kind:              kind,
		Target:            target,
		Username:          username,
		PasswordHash:      passwordHash,
		PreferredLanguage: language,
	}, kind.defaultTTL())
	if err != nil {
		return "", err
	}
	return s.sendRegistrationCode(ctx, rec)
}

// sendRegistrationCode sends a code proving rec's address for the pending
// sign-up, beside any code already out for it.
func (s *Engine) sendRegistrationCode(ctx context.Context, rec pendingChange) (string, error) {
	language := s.messageLanguage(ctx, rec.PreferredLanguage)
	return s.sendVerification(ctx, verificationChallenge{Kind: rec.Kind, Target: rec.Target, PendingID: rec.ID}, func(code, link string, expires time.Time) error {
		if rec.Kind == kindRegisterEmail {
			if s.email == nil {
				return errEmailNotConfigured
			}
			return s.sendEmail(ctx, rec.Target, note{kind: iam.MessageVerification, purpose: purposeSignup, username: rec.Username, lang: language,
				code: code, link: s.emailVerificationURL(link), expires: expires})
		}
		if s.sms == nil {
			return errSMSNotConfigured
		}
		return s.sendSMS(ctx, rec.Target, note{kind: iam.MessageVerification, purpose: purposeSignup, username: rec.Username, lang: language,
			code: code, link: s.phoneVerificationURL(link), expires: expires})
	})
}

// CheckPendingRegistrationConflict reports whether an account or a pending
// sign-up holds email, and whether any claim holds username (a pending
// sign-up's included).
func (s *Engine) CheckPendingRegistrationConflict(ctx context.Context, email, username string) (bool, bool, error) {
	var emailTaken, usernameTaken bool
	email = contact.NormalizeEmail(email)
	username = strings.TrimSpace(username)
	if s.pg != nil {
		taken, err := s.q.UserEmailOrUsernameTaken(ctx, db.UserEmailOrUsernameTakenParams{TenantID: s.tenantKey(ctx), Email: email, UsernameKey: naming.Key(username), AtTime: s.namingNow()})
		if err != nil {
			return false, false, err
		}
		emailTaken, usernameTaken = taken.EmailTaken, taken.UsernameTaken
	}

	// Both answers are always worked out in full: one must not depend on the
	// other, or a taken username would reveal whether the email is taken.
	if s.useEphemeralStore() {
		emailTaken = emailTaken || s.pendingChangeTargetTaken(ctx, kindRegisterEmail, email)
	}
	return emailTaken, usernameTaken, nil
}

// CheckPhoneRegistrationConflict is CheckPendingRegistrationConflict for a
// phone number.
func (s *Engine) CheckPhoneRegistrationConflict(ctx context.Context, phone, username string) (bool, bool, error) {
	var phoneTaken, usernameTaken bool
	phone = contact.NormalizePhone(phone)
	username = strings.TrimSpace(username)

	if s.pg != nil {
		taken, err := s.q.UserPhoneOrUsernameTaken(ctx, db.UserPhoneOrUsernameTakenParams{TenantID: s.tenantKey(ctx), Phone: phone, UsernameKey: naming.Key(username), AtTime: s.namingNow()})
		if err != nil {
			return false, false, err
		}
		phoneTaken, usernameTaken = taken.PhoneTaken, taken.UsernameTaken
	}

	if s.useEphemeralStore() {
		phoneTaken = phoneTaken || s.pendingChangeTargetTaken(ctx, kindRegisterPhone, phone)
	}
	return phoneTaken, usernameTaken, nil
}

// resendRegistration sends the pending sign-up for identifier another code,
// keeping the codes already out, and renews its lifetime. A resend never
// creates an account.
func (s *Engine) resendRegistration(ctx context.Context, identifier string) (string, bool, error) {
	kind := kindRegisterEmail
	if !strings.Contains(identifier, "@") {
		kind = kindRegisterPhone
	}
	rec, ok, err := s.pendingChangeByTarget(ctx, kind, identifier)
	if err != nil || !ok {
		return "", false, err
	}
	if renewed, err := s.renewPendingChange(ctx, rec); err != nil || !renewed {
		return newChallengeHandle(), true, err
	}
	handle, err := s.sendRegistrationCode(ctx, rec)
	return handle, true, err
}

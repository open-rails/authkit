package engine

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/password"
)

// errForcedPasswordReset signals that the user proved their current password
// hash, but user_passwords.reset_required is set so they must reset before
// signing in (and PasswordLogin should email them a reset link or direct
// emailless accounts to support).
var errForcedPasswordReset = errors.New("forced_password_reset_required")

// errForcedPasswordResetWrongPassword signals that a live flagged account
// attempted password login without proving its current password (either a
// wrong password or an unverifiable legacy-reset-required hash). Per owner
// decision (2026-12-28), PasswordLogin still returns the forced-reset response
// and dispatches the cooldown-limited reset email, while counting the attempt
// toward per-IP failure rate limiting / adaptive CAPTCHA.
var errForcedPasswordResetWrongPassword = errors.New("forced_password_reset_wrong_password")

// authenticatePassword is the credential half of a password login once the
// user row is resolved: the stored hash (with the bcrypt import rehash to
// Argon2id), with its credential version captured before checking the hash,
// then the account gate. For live accounts flagged as requiring a password
// reset, any password attempt routes into the forced-reset flow (tracking
// wrong passwords separately for per-IP failure counting), while banned or
// soft-deleted accounts never leak state or send reset mail on a wrong
// password. It mints nothing — PasswordLogin issues the session from its
// outcome.
func (s *Engine) authenticatePassword(ctx context.Context, u *db.User, pass string) (int64, error) {
	if u == nil {
		return 0, authflow.ErrProofUnverifiable
	}
	version, err := s.q.UserCredentialVersion(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	hash, algo, resetRequired, err := s.verifyStoredPassword(ctx, u.ID, pass)
	if errors.Is(err, password.ErrBusy) {
		return 0, err
	}
	if resetRequired || errors.Is(err, errmodel.ErrPasswordResetRequired) {
		if err == nil {
			if accessErr := s.ensureLoginProofAccess(ctx, u); accessErr != nil {
				return 0, accessErr
			}
			return 0, errForcedPasswordReset
		}
		if errors.Is(err, authflow.ErrProofMismatch) || errors.Is(err, errmodel.ErrPasswordResetRequired) {
			// Only live active accounts (not banned and not soft-deleted)
			// trigger the forced-reset flow without proving the password;
			// banned or deleted accounts return a generic mismatch so their
			// state is never leaked and no reset email is dispatched.
			if s.ensureUserAccess(ctx, u) != nil {
				return 0, authflow.ErrProofMismatch
			}
			return 0, errForcedPasswordResetWrongPassword
		}
		return 0, err
	}
	if err != nil {
		return 0, err
	}
	if err := s.ensureLoginProofAccess(ctx, u); err != nil {
		return 0, err
	}
	s.rehashPassword(ctx, u.ID, hash, algo, pass)
	return version.CredentialVersion, nil
}

// verifyStoredPassword checks pass against the account's stored hash. An
// account with none costs one check, as a wrong password does.
func (s *Engine) verifyStoredPassword(ctx context.Context, userID, pass string) (hash, algo string, resetRequired bool, err error) {
	hash, algo, resetRequired, err = s.getPasswordRecord(ctx, userID)
	if err != nil {
		if busy := spendPasswordCheck(ctx, pass); busy != nil {
			return "", "", false, busy
		}
		return "", "", false, errOrUnauthorized(err)
	}
	return hash, algo, resetRequired, verifyPasswordHash(ctx, hash, algo, pass)
}

func errOrUnauthorized(err error) error {
	if err != nil {
		return err
	}
	return authflow.ErrProofMismatch
}

// rejectReusedPassword rejects a candidate new password if it matches the
// account's current verifiable password hash.
func (s *Engine) rejectReusedPassword(ctx context.Context, userID, candidate string) error {
	row, err := s.q.UserPasswordRow(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.HashAlgo != string(iam.HashArgon2id) && row.HashAlgo != string(iam.HashBcrypt) {
		return nil
	}
	err = verifyPasswordHash(ctx, row.PasswordHash, row.HashAlgo, candidate)
	if errors.Is(err, password.ErrBusy) {
		return err
	}
	if err == nil {
		return errmodel.ErrPasswordReused
	}
	return nil
}

// CheckUserPassword is the error-returning form of VerifyUserPassword: nil on
// success, ErrPasswordResetRequired when the stored hash is flagged
// iam.HashLegacyResetRequired or reset_required=true, and a generic
// unauthorized error otherwise. Callers that need to route reset-required
// users (step-up, change-password) should use this form.
func (s *Engine) CheckUserPassword(ctx context.Context, userID, pass string) error {
	if strings.TrimSpace(userID) == "" {
		return errOrUnauthorized(nil)
	}
	hash, algo, resetRequired, err := s.verifyStoredPassword(ctx, userID, pass)
	if err != nil {
		return err
	}
	if resetRequired {
		return errmodel.ErrPasswordResetRequired
	}
	s.rehashPassword(ctx, userID, hash, algo, pass)
	return nil
}

// Rehash is a compare-and-swap: a successful concurrent recovery always wins.
func (s *Engine) rehashPassword(ctx context.Context, userID, hash, algo, pass string) {
	if algo != "bcrypt" {
		return
	}
	if phc, err := password.HashArgon2id(ctx, pass); err == nil {
		_ = s.q.UserPasswordRehash(ctx, db.UserPasswordRehashParams{UserID: userID, OldHash: hash, NewHash: phc})
	}
}

// SetPasswordAfterFreshAuth sets or replaces the password of an account whose
// session recently signed in, invalidates recovery grants and revokes its
// other sessions atomically. keepSessionID may preserve one.
func (s *Engine) SetPasswordAfterFreshAuth(ctx context.Context, userID, new string, keepSessionID *string) error {
	return s.changePassword(ctx, userID, new, keepSessionID, nil, authflow.SessionRevokeReasonPasswordChange)
}

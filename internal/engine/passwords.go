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

// authenticatePassword is the credential half of a password login once the
// user row is resolved: the stored hash (with the bcrypt import rehash to
// Argon2id), with its credential version captured before checking the hash,
// then the account gate, so only the account's own password shows its state.
// It mints nothing — PasswordLogin issues the session from its outcome.
func (s *Engine) authenticatePassword(ctx context.Context, u *db.User, pass string) (int64, error) {
	if u == nil {
		return 0, authflow.ErrProofUnverifiable
	}
	version, err := s.q.UserCredentialVersion(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	hash, algo, resetRequired, err := s.verifyStoredPassword(ctx, u.ID, pass)
	if err != nil {
		return 0, err
	}
	if err := s.ensureLoginProofAccess(ctx, u); err != nil {
		return 0, err
	}
	if resetRequired {
		return 0, errForcedPasswordReset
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

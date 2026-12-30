package engine

import (
	"context"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
)

// finalizeChangeEmail applies a verified email change to an existing user,
// moves its email factor to the new address, revokes every other session and
// tells the previous address.
func (s *Engine) finalizeChangeEmail(ctx context.Context, rec pendingChange, keepSessionID *string) (string, error) {
	u, err := s.getUserByID(ctx, rec.UserID)
	if err != nil || u == nil {
		return "", errOrUnauthorized(err)
	}

	// If the target already matches the current email, just mark it verified.
	if u.Email != nil && strings.EqualFold(*u.Email, rec.Target) {
		receipt, err := s.verifyContactProof(ctx, rec.UserID, rec.Version, passwordlessChannelEmail, rec.Target, keepSessionID)
		return receipt.ID, err
	}

	// Refuse email changes while a forced password reset is pending.
	if resetReq, err := s.q.UserPasswordResetRequired(ctx, rec.UserID); err != nil {
		return "", err
	} else if resetReq {
		return "", errmodel.ErrPasswordResetRequired
	}

	// Re-check uniqueness before committing (not reserved at request time).
	if existing, _ := s.getUserByEmail(ctx, rec.Target); existing != nil && existing.ID != rec.UserID {
		return "", iam.ErrEmailInUse
	}

	changes, err := s.applyContactChange(ctx, rec, passwordlessChannelEmail, keepSessionID, func(q *db.Queries) error {
		if err := mapUserUniqueViolation(q.UserApplyEmailChange(ctx, db.UserApplyEmailChangeParams{ID: rec.UserID, Email: rec.Target})); err != nil {
			return err
		}
		// The account asked for this change with MFA and just proved the new
		// mailbox, so its email factor moves there. Staff, system and import
		// changes never move it (P3, R3).
		return q.MFASetEmailFactorAddress(ctx, db.MFASetEmailFactorAddressParams{UserID: rec.UserID, Email: rec.Target})
	})
	if err != nil {
		return "", err
	}
	s.notifyContactChanges(ctx, rec.UserID, changes)
	return rec.UserID, nil
}

// finalizeChangePhone is finalizeChangeEmail for the phone channel.
func (s *Engine) finalizeChangePhone(ctx context.Context, rec pendingChange, keepSessionID *string) (string, error) {
	u, err := s.getUserByID(ctx, rec.UserID)
	if err != nil || u == nil {
		return "", errOrUnauthorized(err)
	}

	if u.PhoneNumber != nil && strings.EqualFold(*u.PhoneNumber, rec.Target) {
		receipt, err := s.verifyContactProof(ctx, rec.UserID, rec.Version, passwordlessChannelSMS, rec.Target, keepSessionID)
		return receipt.ID, err
	}

	if existing, _ := s.getUserByPhone(ctx, rec.Target); existing != nil && existing.ID != rec.UserID {
		return "", iam.ErrPhoneInUse
	}

	changes, err := s.applyContactChange(ctx, rec, passwordlessChannelSMS, keepSessionID, func(q *db.Queries) error {
		return mapUserUniqueViolation(q.UserApplyPhoneChange(ctx, db.UserApplyPhoneChangeParams{ID: rec.UserID, PhoneNumber: &rec.Target}))
	})
	if err != nil {
		return "", err
	}
	s.notifyContactChanges(ctx, rec.UserID, changes)
	return rec.UserID, nil
}

// applyContactChange commits a recovery-identifier change and the revocation of
// every other session in ONE transaction (as finishPasswordReset does, #199): a
// hijacked contact must never go live while the sessions that hijacked it survive.
// It is a proof like any other (ak#417): re-checked against the account's
// unproven addresses under the account lock (the version-bound record already
// dies with any contact change), and when it replaces the account's only
// unproven address it first retires the pre-proof credentials. It returns the
// identity changes it recorded.
func (s *Engine) applyContactChange(ctx context.Context, rec pendingChange, channel string, keepSessionID *string, apply func(*db.Queries) error) ([]iam.Event, error) {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	locked, err := s.lockLoginAccount(ctx, q, rec.UserID, rec.Version)
	if err != nil {
		return nil, err
	}
	if err := refuseProofBesideUnproven(locked, channel); err != nil {
		return nil, err
	}
	userID := rec.UserID
	proven, err := s.retirePreProofCredentials(ctx, tx, iam.UserIdentity(userID), userID, proofOn(channel), keepSessionID)
	if err != nil {
		return nil, err
	}
	before, err := readAccountIdentity(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if err := apply(q); err != nil {
		return nil, err
	}
	changes, err := identityChanges(ctx, tx, userID, before)
	if err != nil {
		return nil, err
	}
	if err := s.emitEvents(ctx, tx, iam.UserIdentity(userID), changes...); err != nil {
		return nil, err
	}
	revoked, err := revokeSessionsTx(ctx, q, userID, s.accountIssuers(), keepSessionID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.logRevokedSessions(ctx, userID, proven, string(authflow.SessionRevokeReasonContactProven))
	s.logRevokedSessions(ctx, userID, revoked, string(authflow.SessionRevokeReasonContactChange))
	return changes, nil
}

// notifyContactChanged logs a failed notice to a replaced address (without
// the address): the change is already committed.
func (s *Engine) notifyContactChanged(userID string, err error) {
	if err != nil {
		s.log.Error("authkit: contact-change notice to the previous address failed", "user_id", userID, "error_code", noticeErrorCode(err))
	}
}

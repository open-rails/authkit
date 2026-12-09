package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/open-rails/authkit/devicekey"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/internal/secret"
)

const (
	deviceKeyChallengeTTL    = 10 * time.Minute
	deviceKeyLabelMaxLength  = 128
	deviceKeyMaxCodeAttempts = 5

	keyDeviceKeyEnrollment        = "device-key:enrollment:"
	keyDeviceKeyEnrollmentAttempt = "device-key:enrollment-attempt:"
	keyDeviceKeyLogin             = "device-key:login:"
)

var (
	errDeviceKeyInvalid  = authflow.ErrProofUnverifiable
	errDeviceKeyNotFound = errmodel.E(errmodel.CodeNotFound)
)

func (s *Engine) deviceKeysEnabled() error {
	if s == nil || !config.Mounted(s.cfg, iam.RouteDeviceKeys) {
		return iam.ErrDeviceKeysDisabled
	}
	return nil
}

type deviceKeyEnrollment struct {
	Email     string    `json:"email"`
	PublicKey string    `json:"public_key"`
	Label     string    `json:"label,omitempty"`
	CodeHash  string    `json:"code_hash"`
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

type deviceKeyLogin struct {
	DeviceKeyID string    `json:"device_key_id"`
	UserID      string    `json:"user_id,omitempty"`
	PublicKey   string    `json:"public_key,omitempty"`
	Challenge   string    `json:"challenge"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func decodeDeviceKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, errDeviceKeyInvalid
	}
	return decoded, nil
}

func decodeDeviceSignature(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, errDeviceKeyInvalid
	}
	return decoded, nil
}

func deviceKeySigningMessage(domain, encodedChallenge string) ([]byte, error) {
	challenge, err := base64.RawURLEncoding.DecodeString(encodedChallenge)
	if err != nil || len(challenge) != 32 || base64.RawURLEncoding.EncodeToString(challenge) != encodedChallenge {
		return nil, errDeviceKeyInvalid
	}
	return devicekey.Message(domain, challenge), nil
}

// BeginDeviceKeyEnrollment sends an email proof and records the proposed key.
// Past the address's or key's send quota it answers a ceremony like any
// other and stores and sends nothing.
func (s *Engine) BeginDeviceKeyEnrollment(ctx context.Context, email, publicKey, label string) (authflow.DeviceKeyChallenge, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	if s.pg == nil {
		return authflow.DeviceKeyChallenge{}, s.requirePG()
	}
	if !s.useEphemeralStore() {
		return authflow.DeviceKeyChallenge{}, authflow.ErrProofUnverifiable
	}
	email = contact.NormalizeEmail(email)
	if err := contact.ValidateEmail(email); err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	decodedPublicKey, err := decodeDeviceKey(publicKey)
	if err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	publicKey = base64.RawURLEncoding.EncodeToString(decodedPublicKey)
	label = strings.TrimSpace(label)
	if len(label) > deviceKeyLabelMaxLength {
		return authflow.DeviceKeyChallenge{}, errDeviceKeyInvalid
	}
	if !s.EmailAvailable() {
		return authflow.DeviceKeyChallenge{}, errmodel.ErrEmailUnavailable
	}

	now := time.Now().UTC()
	result := authflow.DeviceKeyChallenge{ID: secret.Token(32), Challenge: secret.Token(32), ExpiresAt: now.Add(deviceKeyChallengeTTL)}
	if !s.admitCode(ctx, ratelimit.RLDeviceKeyEnrollBeginIdentifier, email) || !s.admitCode(ctx, ratelimit.RLDeviceKeyEnrollBeginIdentifier, publicKey) {
		return result, nil
	}
	code := secret.Digits(6)
	record := deviceKeyEnrollment{
		Email: email, PublicKey: publicKey, Label: label,
		CodeHash: secret.Hash(code), Challenge: result.Challenge, ExpiresAt: result.ExpiresAt,
	}
	if err := s.ephemSetJSON(ctx, keyDeviceKeyEnrollment+result.ID, record, deviceKeyChallengeTTL); err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	if err := s.sendEmail(ctx, email, note{kind: iam.MessageVerification, purpose: purposeDeviceKeyEnrollment, lang: s.messageLanguage(ctx, ""),
		code: code, expires: result.ExpiresAt}); err != nil {
		_ = s.ephemDel(ctx, keyDeviceKeyEnrollment+result.ID)
		return authflow.DeviceKeyChallenge{}, err
	}
	return result, nil
}

// FinishDeviceKeyEnrollment consumes both proofs, enrolls the key, and mints no
// refresh session. An existing account with a usable second factor must also
// present one independent of the emailed code (secondFactor: a TOTP or SMS
// code, or a backup code) — email possession alone never enrolls a standing
// credential on an MFA-protected account (#293, P1). A revoked key, or one
// bound to another account, is refused before any second factor is asked for,
// and a backup code is spent only by the enrollment that commits (R4).
func (s *Engine) FinishDeviceKeyEnrollment(ctx context.Context, enrollmentID, code, signature, secondFactor string) (authflow.DeviceKeyAuthResult, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	enrollmentID = strings.TrimSpace(enrollmentID)
	var record deviceKeyEnrollment
	ok, err := s.ephemGetJSON(ctx, keyDeviceKeyEnrollment+enrollmentID, &record)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key enrollment: read ceremony: %w", err)
	}
	if !ok {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	if !secret.Equal(record.CodeHash, secret.Hash(strings.TrimSpace(code))) {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	publicKey, err := decodeDeviceKey(record.PublicKey)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	sig, err := decodeDeviceSignature(signature)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	message, err := deviceKeySigningMessage(devicekey.EnrollmentDomain, record.Challenge)
	if err != nil || !ed25519.Verify(publicKey, message, sig) {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}

	user, err := s.getUserByEmail(ctx, record.Email)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return authflow.DeviceKeyAuthResult{}, err
	}
	owner := ""
	if user != nil {
		owner = user.ID
	}
	if err := deviceKeyEnrollable(ctx, s.q, publicKey, owner); err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	mfaProof, backupCode := false, ""
	if user != nil {
		if err := s.ensureLoginProofAccess(ctx, user); err != nil {
			return authflow.DeviceKeyAuthResult{}, err
		}
		status, err := s.mfaStatus(ctx, user.ID)
		if err != nil {
			return authflow.DeviceKeyAuthResult{}, err
		}
		if s.TwoFactorEnabled() && status.Satisfied {
			factors, backupHashes, err := s.deviceKeySecondFactors(ctx, user.ID)
			if err != nil {
				return authflow.DeviceKeyAuthResult{}, err
			}
			if strings.TrimSpace(secondFactor) == "" {
				method, err := s.challengeDeviceKeySecondFactor(ctx, user, enrollmentID, factors, len(backupHashes) > 0)
				if err != nil {
					return authflow.DeviceKeyAuthResult{}, err
				}
				return authflow.DeviceKeyAuthResult{}, &authflow.DeviceKeySecondFactorRequired{Method: method}
			}
			if backupCode, mfaProof = s.verifyDeviceKeySecondFactor(ctx, user.ID, enrollmentID, factors, backupHashes, strings.TrimSpace(secondFactor)); !mfaProof {
				return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
			}
		}
		// The session MFA gate every login passes: a holder of an MFA-required
		// role without a second factor, or any account when enrollment is
		// mandatory, enrolls one before it may hold a standing credential.
		if err := s.requireSessionMFAStateOn(ctx, s.pg, user.ID, deviceKeyEnrollmentMethods(mfaProof), status, nil); err != nil {
			return authflow.DeviceKeyAuthResult{}, err
		}
		if user.DeletedAt != nil {
			return authflow.DeviceKeyAuthResult{}, s.deviceKeyRecovery(ctx, user, deviceKeyEnrollmentMethods(mfaProof))
		}
	} else if s.TwoFactorEnabled() && s.requireMFAEnrollment() {
		return authflow.DeviceKeyAuthResult{}, iam.ErrTwoFAEnrollmentRequired
	}
	// The emailed code proves the owner's mailbox, so a new key is never a
	// device to challenge; the client's device still counts its accounts.
	device := authflow.SignInDeviceFrom(ctx)
	if user != nil {
		err = s.admitAccountOnDevice(ctx, user.ID, device)
	} else {
		err = s.admitNewAccount(ctx)
	}
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}

	var consumed deviceKeyEnrollment
	ok, err = s.ephemConsumeJSON(ctx, keyDeviceKeyEnrollment+enrollmentID, &consumed)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key enrollment: consume ceremony: %w", err)
	}
	if !ok || consumed.Challenge != record.Challenge || consumed.CodeHash != record.CodeHash || consumed.PublicKey != record.PublicKey {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	_ = s.ephemDel(ctx, keyDeviceKeyEnrollmentAttempt+enrollmentID)

	deviceKey, userID, created, err := s.enrollDeviceKey(ctx, record, publicKey, mfaProof, backupCode)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	if user == nil {
		if err := s.admitAccountOnDevice(ctx, userID, device); err != nil {
			return authflow.DeviceKeyAuthResult{}, err
		}
	}
	if user != nil && created {
		s.notifyDeviceKeyEnrolled(ctx, user, deviceKey)
	}
	accessToken, expiresAt, err := s.mintDeviceKeyAccessToken(ctx, userID, deviceKey.ID, deviceKeyEnrollmentMethods(mfaProof))
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	return authflow.DeviceKeyAuthResult{UserID: userID, AccessToken: accessToken, ExpiresAt: expiresAt, DeviceKey: deviceKey}, nil
}

// deviceKeyEnrollmentMethods is what an enrollment proves: the key, the
// emailed code and, on an account with a second factor, that factor.
func deviceKeyEnrollmentMethods(mfaProof bool) []string {
	if mfaProof {
		return []string{"device_key", "email", "otp", "mfa"}
	}
	return []string{"device_key", "email"}
}

// deviceKeyEnrollmentProof is the first factor an enrollment presents: the
// emailed code. The email factor reads the same mailbox, so it never counts
// as a second factor here, as at login (independentFactor).
var deviceKeyEnrollmentProof = loginProof{Input: loginSessionInput{AuthMethods: []string{"email"}}}

// deviceKeySecondFactors are the account's usable factors independent of the
// emailed enrollment code, default first, and the hashes of its backup codes.
func (s *Engine) deviceKeySecondFactors(ctx context.Context, userID string) ([]authflow.MFAFactor, []string, error) {
	settings, err := s.Get2FASettings(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	return s.loginFactors(deviceKeyEnrollmentProof, settings), settings.BackupCodes, nil
}

// deviceKeyEnrollable refuses a public key that is revoked or bound to an
// account other than owner ("" for an account the enrollment would create).
func deviceKeyEnrollable(ctx context.Context, q *db.Queries, publicKey []byte, owner string) error {
	key, err := q.DeviceKeyByPublicKey(ctx, publicKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if key.RevokedAt != nil || key.UserID != owner {
		return errDeviceKeyInvalid
	}
	return nil
}

// publicDeviceKey is the one mapping from a device key row.
func publicDeviceKey(k db.UserDeviceKey) iam.DeviceKey {
	return iam.DeviceKey{ID: k.ID, Label: nullable(deref(k.Label)), PublicKey: k.PublicKey, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt}
}

// challengeDeviceKeySecondFactor names the proof the retry carries in
// code_2fa, sending the SMS code first. An account whose only factor is email
// proves with a backup code, or enrolls an independent factor.
func (s *Engine) challengeDeviceKeySecondFactor(ctx context.Context, user *db.User, enrollmentID string, factors []authflow.MFAFactor, backupCodes bool) (string, error) {
	if len(factors) == 0 {
		if backupCodes {
			return "backup_code", nil
		}
		return "", iam.ErrTwoFAEnrollmentRequired
	}
	if factors[0].Method == "sms" {
		if _, err := s.send2FACodeForUser(ctx, user, deviceKeyCodeScope(enrollmentID), factors[0]); err != nil {
			return "", err
		}
	}
	return factors[0].Method, nil
}

// verifyDeviceKeySecondFactor accepts a TOTP code or the SMS code sent for
// this enrollment, spending it, or one of the account's backup codes, which it
// returns unspent for enrollDeviceKey to spend; never the email factor's.
func (s *Engine) verifyDeviceKeySecondFactor(ctx context.Context, userID, enrollmentID string, factors []authflow.MFAFactor, backupHashes []string, code string) (backupCode string, ok bool) {
	for _, f := range factors {
		var ok bool
		var err error
		switch f.Method {
		case "totp":
			ok, err = s.verifyTOTPFactorCode(ctx, f, code)
		case "sms":
			ok, err = s.consumeMFAStepUpCode(ctx, userID, deviceKeyCodeScope(enrollmentID), secret.Hash(code), "sms")
		}
		if err == nil && ok {
			return "", true
		}
	}
	if normalized := normalizeBackupCode(code); normalized != "" {
		hash := secret.Hash(normalized)
		for _, stored := range backupHashes {
			if secret.Equal(stored, hash) {
				return code, true
			}
		}
	}
	return "", false
}

// deviceKeyCodeScope binds an SMS code to one enrollment ceremony.
func deviceKeyCodeScope(enrollmentID string) string { return "device-key:" + secret.Hash(enrollmentID) }

// notifyDeviceKeyEnrolled is best-effort: the key is already enrolled, so a
// delivery failure is logged rather than reported as a failed enrollment.
func (s *Engine) notifyDeviceKeyEnrolled(ctx context.Context, u *db.User, key iam.DeviceKey) {
	if s.email == nil || u.Email == nil {
		return
	}
	if err := s.sendEmail(ctx, *u.Email, note{kind: iam.MessageDeviceKeyEnrolled, userID: u.ID, username: deref(u.Username),
		lang: s.userLanguage(ctx, u.ID), device: deref(key.Label), at: key.CreatedAt}); err != nil {
		s.log.ErrorContext(ctx, "authkit: device-key enrollment notice failed", "user_id", u.ID, "error", err)
	}
}

// enrollDeviceKey inserts the key (created=true) or returns the identical key
// already enrolled on the same account (created=false). A second-factor proof
// binds the key to it (mfa_proven_at), including a re-enrollment of a key
// enrolled before the account had one. A backupCode proof is spent in the same
// transaction.
func (s *Engine) enrollDeviceKey(ctx context.Context, record deviceKeyEnrollment, publicKey []byte, mfaProof bool, backupCode string) (iam.DeviceKey, string, bool, error) {
	user, err := s.getUserByEmail(ctx, record.Email)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return iam.DeviceKey{}, "", false, err
	}
	if user != nil {
		if err := s.ensureUserAccess(ctx, user); err != nil {
			return iam.DeviceKey{}, "", false, err
		}
	} else {
		allowed, err := s.registrationAdmitted(ctx)
		if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		if !allowed {
			return iam.DeviceKey{}, "", false, errmodel.ErrRegistrationDisabled
		}
		// A device-key enrollment carries no agreements.
		if err := s.requireRegistrationAgreements(nil); err != nil {
			return iam.DeviceKey{}, "", false, err
		}
	}

	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return iam.DeviceKey{}, "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.qtx(tx)
	createdAccount := false
	if user == nil {
		userID, err := newUUIDV7String()
		if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		inserted, err := q.DeviceKeyEnrollUserInsert(ctx, db.DeviceKeyEnrollUserInsertParams{ID: userID, TenantID: s.tenantKey(ctx), Email: record.Email})
		if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		if inserted == 1 {
			createdAccount = true
			if err := s.emitEvents(ctx, tx, iam.UserIdentity(userID), userEvent(iam.EventUserRegistered, userID)); err != nil {
				return iam.DeviceKey{}, "", false, err
			}
		}
	}
	account, err := q.UserByEmail(ctx, db.UserByEmailParams{TenantID: s.tenantKey(ctx), Email: record.Email})
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
	}
	if err != nil {
		return iam.DeviceKey{}, "", false, err
	}
	userID := account.ID
	if !createdAccount {
		// Serialize against concurrent bans, deletions, imports, and MFA
		// enrollment changes, then re-verify account access and MFA under the
		// lock so a TOCTOU race cannot bypass them.
		if _, err := q.MFALockUser(ctx, userID); errors.Is(err, pgx.ErrNoRows) {
			return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
		} else if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		account, err = q.TenantUserByID(ctx, db.TenantUserByIDParams{TenantID: s.tenantKey(ctx), ID: userID})
		if errors.Is(err, pgx.ErrNoRows) {
			return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
		}
		if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		if account.Email == nil || *account.Email != record.Email {
			return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
		}
		if err := s.ensureUserAccess(ctx, &account); err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		if s.TwoFactorEnabled() {
			settings, settingsErr := s.get2FASettings(ctx, q, userID)
			status, err := s.mfaStatusWith(settings, settingsErr)
			if err != nil {
				return iam.DeviceKey{}, "", false, err
			}
			if status.Satisfied && !mfaProof {
				return iam.DeviceKey{}, "", false, errTwoFARequired
			}
			if err := s.requireSessionMFAStateOn(ctx, tx, userID, deviceKeyEnrollmentMethods(mfaProof), status, nil); err != nil {
				return iam.DeviceKey{}, "", false, err
			}
		}
	}
	// The emailed enrollment code proves the address (ak#393).
	proven, err := s.retirePreProofCredentials(ctx, tx, iam.UserIdentity(userID), userID, proofOn(passwordlessChannelEmail), nil)
	if err != nil {
		return iam.DeviceKey{}, "", false, err
	}
	if err := q.UserSetEmailVerified(ctx, db.UserSetEmailVerifiedParams{ID: userID, EmailVerified: true}); err != nil {
		return iam.DeviceKey{}, "", false, err
	}

	existing, err := q.DeviceKeyByPublicKey(ctx, publicKey)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return iam.DeviceKey{}, "", false, err
	}
	if found && (existing.UserID != userID || existing.RevokedAt != nil) {
		return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
	}
	if backupCode != "" {
		spent, err := s.verifyBackupCode(ctx, q, userID, backupCode)
		if err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		if !spent {
			return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
		}
	}
	if found {
		if mfaProof {
			if err := q.DeviceKeyMarkMFAProven(ctx, existing.ID); err != nil {
				return iam.DeviceKey{}, "", false, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return iam.DeviceKey{}, "", false, err
		}
		s.logRevokedSessions(ctx, userID, proven, string(authflow.SessionRevokeReasonContactProven))
		return publicDeviceKey(existing), userID, false, nil
	}

	inserted, err := q.DeviceKeyInsert(ctx, db.DeviceKeyInsertParams{UserID: userID, PublicKey: publicKey, Label: nullable(record.Label), MfaProven: mfaProof})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return iam.DeviceKey{}, "", false, errDeviceKeyInvalid
		}
		return iam.DeviceKey{}, "", false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return iam.DeviceKey{}, "", false, err
	}
	s.logRevokedSessions(ctx, userID, proven, string(authflow.SessionRevokeReasonContactProven))
	return publicDeviceKey(inserted), userID, true, nil
}

// RecordFailedDeviceKeyEnrollment bounds online guessing without consuming a valid ceremony on one typo.
func (s *Engine) RecordFailedDeviceKeyEnrollment(ctx context.Context, enrollmentID string) {
	enrollmentID = strings.TrimSpace(enrollmentID)
	if enrollmentID == "" || !s.useEphemeralStore() {
		return
	}
	if s.recordFailedAttempt(ctx, keyDeviceKeyEnrollmentAttempt+enrollmentID, deviceKeyChallengeTTL, deviceKeyMaxCodeAttempts) {
		_ = s.ephemDel(ctx, keyDeviceKeyEnrollment+enrollmentID)
	}
}

// BeginDeviceKeyLogin returns an indistinguishable challenge for active, revoked, and unknown ids.
func (s *Engine) BeginDeviceKeyLogin(ctx context.Context, deviceKeyID string) (authflow.DeviceKeyChallenge, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	if s.pg == nil {
		return authflow.DeviceKeyChallenge{}, s.requirePG()
	}
	deviceKeyID = strings.TrimSpace(deviceKeyID)
	if _, err := uuid.Parse(deviceKeyID); err != nil {
		return authflow.DeviceKeyChallenge{}, errDeviceKeyInvalid
	}
	if !s.useEphemeralStore() {
		return authflow.DeviceKeyChallenge{}, authflow.ErrProofUnverifiable
	}
	record := deviceKeyLogin{DeviceKeyID: deviceKeyID}
	if key, err := s.q.DeviceKeyActive(ctx, deviceKeyID); err == nil {
		if err := s.requireTenantUser(ctx, s.q, key.UserID); err == nil {
			record.UserID, record.PublicKey = key.UserID, base64.RawURLEncoding.EncodeToString(key.PublicKey)
		} else if !errors.Is(err, iam.ErrUserNotFound) {
			return authflow.DeviceKeyChallenge{}, err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return authflow.DeviceKeyChallenge{}, err
	}
	now := time.Now().UTC()
	result := authflow.DeviceKeyChallenge{ID: secret.Token(32), Challenge: secret.Token(32), ExpiresAt: now.Add(deviceKeyChallengeTTL)}
	record.Challenge, record.ExpiresAt = result.Challenge, result.ExpiresAt
	if err := s.ephemSetJSON(ctx, keyDeviceKeyLogin+result.ID, record, deviceKeyChallengeTTL); err != nil {
		return authflow.DeviceKeyChallenge{}, err
	}
	return result, nil
}

// FinishDeviceKeyLogin atomically consumes a challenge and issues only a short access token.
// errDeviceKeyInvalid refuses the proof; a store that cannot be read is its own error.
func (s *Engine) FinishDeviceKeyLogin(ctx context.Context, challengeID, signature string) (authflow.DeviceKeyAuthResult, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	var record deviceKeyLogin
	ok, err := s.ephemGetJSON(ctx, keyDeviceKeyLogin+strings.TrimSpace(challengeID), &record)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key login: read challenge: %w", err)
	}
	if !ok || record.UserID == "" || record.PublicKey == "" {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	if err := s.requireTenantUser(ctx, s.q, record.UserID); errors.Is(err, iam.ErrUserNotFound) {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	} else if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key login: read user: %w", err)
	}
	publicKey, err := decodeDeviceKey(record.PublicKey)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	sig, err := decodeDeviceSignature(signature)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	message, err := deviceKeySigningMessage(devicekey.LoginDomain, record.Challenge)
	if err != nil || !ed25519.Verify(publicKey, message, sig) {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}
	var consumed deviceKeyLogin
	ok, err = s.ephemConsumeJSON(ctx, keyDeviceKeyLogin+strings.TrimSpace(challengeID), &consumed)
	if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key login: consume challenge: %w", err)
	}
	if !ok || consumed.Challenge != record.Challenge || consumed.DeviceKeyID != record.DeviceKeyID {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	}

	touched, err := s.q.DeviceKeyTouch(ctx, db.DeviceKeyTouchParams{ID: record.DeviceKeyID, UserID: record.UserID})
	if errors.Is(err, pgx.ErrNoRows) {
		// Revoked since the challenge was issued.
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	} else if err != nil {
		return authflow.DeviceKeyAuthResult{}, fmt.Errorf("device-key login: touch key: %w", err)
	}
	deviceKey := publicDeviceKey(touched)
	// A key counts as a second factor only when its enrollment proved one; any
	// other key signs in only where a password alone would.
	methods := []string{"device_key"}
	if touched.MfaProvenAt != nil {
		methods = append(methods, "mfa")
	}
	accessToken, expiresAt, err := s.mintDeviceKeyAccessToken(ctx, record.UserID, deviceKey.ID, methods)
	if errors.Is(err, pgx.ErrNoRows) {
		return authflow.DeviceKeyAuthResult{}, errDeviceKeyInvalid
	} else if err != nil {
		return authflow.DeviceKeyAuthResult{}, err
	}
	return authflow.DeviceKeyAuthResult{UserID: record.UserID, AccessToken: accessToken, ExpiresAt: expiresAt, DeviceKey: deviceKey}, nil
}

// DeviceKeys returns the account's device keys in enrollment order, revoked
// ones included. ErrDeviceKeysDisabled unless RouteDeviceKeys is mounted.
func (s *Engine) DeviceKeys(ctx context.Context, userID string) ([]iam.DeviceKey, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return nil, err
	}
	if err := s.requireTenantUser(ctx, s.q, userID); err != nil {
		return nil, err
	}
	if !isUUID(strings.TrimSpace(userID)) {
		return []iam.DeviceKey{}, nil
	}
	return s.deviceKeys(ctx, strings.TrimSpace(userID))
}

func (s *Engine) deviceKeys(ctx context.Context, userID string) ([]iam.DeviceKey, error) {
	rows, err := s.q.DeviceKeysByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	keys := make([]iam.DeviceKey, 0, len(rows))
	for _, k := range rows {
		keys = append(keys, publicDeviceKey(k))
	}
	return keys, nil
}

// RevokeDeviceKey revokes the account's key targetID; a revoked key stays
// revoked, and a key the account does not hold is not_found.
// currentID is the key behind the caller's token ("" for a browser session):
// it is checked live in the same transaction, so a revoked machine cannot use
// the rest of its access token to revoke a replacement.
func (s *Engine) RevokeDeviceKey(ctx context.Context, userID, currentID, targetID string) error {
	if err := s.deviceKeysEnabled(); err != nil {
		return err
	}
	if !isUUID(userID) || !isUUID(targetID) {
		return errDeviceKeyNotFound
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.qtx(tx)
	// Lock the user row first to establish a total lock order (users ->
	// user_device_keys) and prevent AB/BA deadlocks with concurrent revocations
	// and credential mutations.
	if _, err := q.MFALockUser(ctx, userID); errors.Is(err, pgx.ErrNoRows) {
		return errDeviceKeyNotFound
	} else if err != nil {
		return err
	}
	if currentID != "" && currentID != targetID {
		active, err := q.DeviceKeyIsActiveForUpdate(ctx, db.DeviceKeyIsActiveForUpdateParams{ID: currentID, UserID: userID})
		if err != nil {
			return err
		}
		if !active {
			return iam.ErrSessionRevoked
		}
	}
	n, err := q.DeviceKeyRevoke(ctx, db.DeviceKeyRevokeParams{ID: targetID, UserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return errDeviceKeyNotFound
	}
	return tx.Commit(ctx)
}

// RelabelDeviceKey sets the label of the account's live key id (empty clears
// it); not_found when the account holds no such live key.
func (s *Engine) RelabelDeviceKey(ctx context.Context, userID, id, label string) (iam.DeviceKey, error) {
	if err := s.deviceKeysEnabled(); err != nil {
		return iam.DeviceKey{}, err
	}
	if !isUUID(id) {
		return iam.DeviceKey{}, errDeviceKeyNotFound
	}
	label = strings.TrimSpace(label)
	if len(label) > deviceKeyLabelMaxLength {
		return iam.DeviceKey{}, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("label"))
	}
	row, err := s.q.DeviceKeyRelabel(ctx, db.DeviceKeyRelabelParams{Label: nullable(label), ID: id, UserID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.DeviceKey{}, errDeviceKeyNotFound
	}
	if err != nil {
		return iam.DeviceKey{}, err
	}
	return publicDeviceKey(row), nil
}

// revokeAllDeviceKeys revokes every live key of userID on q and returns the
// count (ban, soft delete, account emergency revoke).
func (s *Engine) revokeAllDeviceKeys(ctx context.Context, q db.DBTX, userID string) (int64, error) {
	return db.New(q).DeviceKeysRevokeAllExcept(ctx, db.DeviceKeysRevokeAllExceptParams{UserID: userID})
}

// RevokeOtherDeviceKeys atomically revokes every key except the live key that
// minted the caller's email-proven token.
func (s *Engine) RevokeOtherDeviceKeys(ctx context.Context, userID, currentID string) error {
	if !isUUID(userID) || !isUUID(currentID) {
		return errDeviceKeyInvalid
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.qtx(tx)
	if _, err := q.MFALockUser(ctx, userID); errors.Is(err, pgx.ErrNoRows) {
		return errDeviceKeyInvalid
	} else if err != nil {
		return err
	}
	active, err := q.DeviceKeyIsActiveForUpdate(ctx, db.DeviceKeyIsActiveForUpdateParams{ID: currentID, UserID: userID})
	if err != nil || !active {
		return errDeviceKeyInvalid
	}
	if _, err := q.DeviceKeysRevokeAllExcept(ctx, db.DeviceKeysRevokeAllExceptParams{UserID: userID, KeepID: &currentID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/secret"
)

// Two-factor authentication: enrolment (factors + backup codes), the account
// gate, login and step-up code send/verify, challenges, and factor resolution.
// TOTP crypto and phone-2FA-setup codes live in flow_totp.go; this file is the
// account-level 2FA machine on top of the mfa_factors/mfa_settings tables.

// factorEnable is one factor insert. Phone and Email are the destination the
// setup code proved; the factor stays bound to it. ProvenSessionID names the
// session whose holder just proved possession of the new factor (#389).
type factorEnable struct {
	UserID          string
	Method          string
	Phone           *string
	Email           *string
	TOTPSecret      []byte
	LastTOTPStep    *int64
	MakeDefault     bool
	Mode            authflow.FactorEnrollmentMode
	ProvenSessionID string
}

// enable2FA adds the factor: the outcome carries it, the new plaintext backup
// codes (the first factor's only) and whether ProvenSessionID was marked
// 2FA-verified.
func (s *Engine) enable2FA(ctx context.Context, in factorEnable) (authflow.TwoFactorEnrollOutcome, error) {
	userID, method, phoneNumber, totpSecret, lastTOTPStep, makeDefault, mode := in.UserID, in.Method, in.Phone, in.TOTPSecret, in.LastTOTPStep, in.MakeDefault, in.Mode
	if s.pg == nil {
		return authflow.TwoFactorEnrollOutcome{}, fmt.Errorf("postgres not configured")
	}

	if mode != authflow.FirstFactorOnly && mode != authflow.AllowAdditionalFactors {
		return authflow.TwoFactorEnrollOutcome{}, fmt.Errorf("invalid factor enrollment mode")
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method != "email" && method != "sms" && method != "totp" {
		return authflow.TwoFactorEnrollOutcome{}, fmt.Errorf("invalid 2FA method: must be 'email', 'sms', or 'totp'")
	}
	if method == "sms" && (phoneNumber == nil || *phoneNumber == "") {
		return authflow.TwoFactorEnrollOutcome{}, fmt.Errorf("phone number required for SMS 2FA")
	}
	if method == "totp" && len(totpSecret) == 0 {
		return authflow.TwoFactorEnrollOutcome{}, fmt.Errorf("totp secret required for TOTP 2FA")
	}

	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	qtx := s.qtx(tx)
	if proof, ok := ctx.Value(loginEnrollmentKey{}).(loginProof); ok {
		if _, err := s.lockLoginAccount(ctx, qtx, userID, proof.Version); err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
		if _, err := s.loadLoginProof(ctx, userID, proof.nonce); err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
		if err := s.validateLoginProofSource(ctx, tx, proof); err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
	} else if _, err := qtx.MFALockUser(ctx, userID); err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}

	var currentBackupCodes []string
	if settings, err := qtx.MFASettingsByUser(ctx, userID); err == nil {
		currentBackupCodes = settings.BackupCodes
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return authflow.TwoFactorEnrollOutcome{}, err
	}

	factors, err := qtx.MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}
	firstFactor := len(factors) == 0
	upgrade := false
	if mode == authflow.FirstFactorOnly && !firstFactor {
		_, pending := ctx.Value(loginEnrollmentKey{}).(loginProof)
		upgrade = pending && strongFactorMethod(method)
		for _, factor := range factors {
			if strongFactorMethod(factor.Method) {
				upgrade = false
			}
		}
		if !upgrade {
			return authflow.TwoFactorEnrollOutcome{}, errmodel.ErrTwoFAFactorExists
		}
	}
	for _, factor := range factors {
		if factor.Method == method {
			return authflow.TwoFactorEnrollOutcome{}, errmodel.ErrTwoFAFactorExists
		}
	}
	makeDefault = makeDefault || firstFactor || upgrade

	plaintextCodes := []string(nil)
	if len(currentBackupCodes) == 0 {
		plaintextCodes, currentBackupCodes = generateBackupCodes()
	}

	if makeDefault {
		if err := qtx.MFAClearDefaultFactors(ctx, userID); err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
	}
	var email *string
	if method == "email" {
		email = in.Email
	}
	factor, err := qtx.MFAInsertFactor(ctx, db.MFAInsertFactorParams{
		UserID:       userID,
		Method:       method,
		PhoneNumber:  phoneNumber,
		TotpSecret:   totpSecret,
		LastTotpStep: lastTOTPStep,
		IsDefault:    makeDefault,
		Email:        email,
	})
	if err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}

	if err := qtx.MFAUpsertSettings(ctx, db.MFAUpsertSettingsParams{
		UserID:      userID,
		BackupCodes: currentBackupCodes,
	}); err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}
	verified := false
	qualifies := true
	if method == "email" {
		required, err := s.userRequiresMFA(ctx, tx, userID)
		if err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
		qualifies = !required
	}
	if qualifies {
		verified, err = s.markEnrollingSessionTx(ctx, qtx, userID, in.ProvenSessionID, method)
		if err != nil {
			return authflow.TwoFactorEnrollOutcome{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}
	return authflow.TwoFactorEnrollOutcome{Kind: authflow.TwoFactorEnrollEnabled, Method: method, Factor: twoFactorFactorFromFields(factor),
		BackupCodes: plaintextCodes, SessionVerified: verified}, nil
}

// markEnrollingSessionTx records the enrollment code as the session's second
// factor, exactly as POST /step-up/2fa with the new factor would. An email/SMS
// factor on the channel that was the session's first factor is not independent.
func (s *Engine) markEnrollingSessionTx(ctx context.Context, q *db.Queries, userID, sessionID, method string) (bool, error) {
	if strings.TrimSpace(sessionID) == "" {
		return false, nil
	}
	fresh, err := q.SessionFreshSinceForUpdate(ctx, db.SessionFreshSinceForUpdateParams{UserID: userID, SessionID: sessionID, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !independentFactor(loginProof{Input: loginSessionInput{AuthMethods: fresh.AuthMethods}}, authflow.MFAFactor{Method: method}) {
		return false, nil
	}
	n, err := q.SessionMarkAuthenticated(ctx, db.SessionMarkAuthenticatedParams{
		SessionID: sessionID, UserID: userID, Issuer: s.cfg.Issuer,
		AuthMethods: authflow.NormalizeAuthMethods([]string{method, "otp", "mfa"}),
	})
	return n > 0, err
}

// Disable2FA removes every second factor unless current policy requires one,
// and tells the account when it had one.
func (s *Engine) Disable2FA(ctx context.Context, userID string) error {
	if s.pg == nil {
		return fmt.Errorf("postgres not configured")
	}
	tx, err := s.beginAuthorityTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockAuthority(ctx, tx); err != nil {
		return err
	}
	qtx := s.qtx(tx)
	if _, err := qtx.MFALockUser(ctx, userID); err != nil {
		return err
	}
	if required, err := s.userRequiresMFA(ctx, tx, userID); err != nil {
		return err
	} else if required {
		held, err := s.holdsAnyPasskey(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !s.PasskeysEnabled() || !held {
			return iam.ErrTwoFARequiredByPolicy
		}
	}
	factors, err := qtx.MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return err
	}
	if err := qtx.MFADeleteAllFactors(ctx, userID); err != nil {
		return err
	}
	if err := s.pruneRecoveryCodes(ctx, qtx, userID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if len(factors) > 0 {
		s.notifyUser(ctx, userID, note{kind: iam.MessageTwoFactorDisabled})
	}
	return nil
}

// Disable2FAFactor removes one second factor; the last one disables MFA as
// Disable2FA does, telling the account, and a removed default passes to
// another factor. A factor the account does not hold is not_found.
func (s *Engine) Disable2FAFactor(ctx context.Context, userID, factorID string) error {
	if s.pg == nil {
		return fmt.Errorf("postgres not configured")
	}
	if !isUUID(factorID) {
		return errFactorNotFound
	}
	tx, err := s.beginAuthorityTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockAuthority(ctx, tx); err != nil {
		return err
	}
	qtx := s.qtx(tx)
	if _, err := qtx.MFALockUser(ctx, userID); err != nil {
		return err
	}
	rows, err := qtx.MFADeleteFactor(ctx, db.MFADeleteFactorParams{UserID: userID, ID: factorID})
	if err != nil {
		return err
	}
	if rows == 0 {
		return errFactorNotFound
	}
	factors, err := qtx.MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return err
	}
	if required, err := s.userRequiresMFA(ctx, tx, userID); err != nil {
		return err
	} else if required {
		usable, err := s.policyMFAEnrolled(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !usable {
			return iam.ErrTwoFARequiredByPolicy
		}
	}
	if len(factors) == 0 {
		if err := s.pruneRecoveryCodes(ctx, qtx, userID); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		s.notifyUser(ctx, userID, note{kind: iam.MessageTwoFactorDisabled})
		return nil
	}
	if !slices.ContainsFunc(factors, func(f db.MfaFactor) bool { return f.IsDefault }) {
		if _, err := qtx.MFASetDefaultFactor(ctx, db.MFASetDefaultFactorParams{UserID: userID, ID: factors[0].ID}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// errFactorNotFound: the account holds no such second factor.
var errFactorNotFound = errmodel.E(errmodel.CodeNotFound)

// SetDefault2FAFactor makes the account's factor factorID its default and
// returns it; not_found when the account holds no such factor.
func (s *Engine) SetDefault2FAFactor(ctx context.Context, userID, factorID string) (authflow.MFAFactor, error) {
	if !isUUID(factorID) {
		return authflow.MFAFactor{}, errFactorNotFound
	}
	if err := s.setDefault2FAFactor(ctx, userID, factorID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return authflow.MFAFactor{}, errFactorNotFound
		}
		return authflow.MFAFactor{}, err
	}
	factors, err := s.listUser2FAFactors(ctx, userID)
	if err != nil {
		return authflow.MFAFactor{}, err
	}
	for _, f := range factors {
		if f.ID == factorID {
			return f, nil
		}
	}
	return authflow.MFAFactor{}, errFactorNotFound
}

func (s *Engine) setDefault2FAFactor(ctx context.Context, userID, factorID string) error {
	if s.pg == nil {
		return fmt.Errorf("postgres not configured")
	}
	if strings.TrimSpace(factorID) == "" {
		return fmt.Errorf("factor id required")
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	qtx := s.qtx(tx)
	if _, err := qtx.MFALockUser(ctx, userID); err != nil {
		return err
	}
	factors, err := qtx.MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return err
	}
	var selected *db.MfaFactor
	for i := range factors {
		if factors[i].ID == factorID {
			selected = &factors[i]
			break
		}
	}
	if selected == nil {
		return pgx.ErrNoRows
	}
	if err := qtx.MFAClearDefaultFactors(ctx, userID); err != nil {
		return err
	}
	if _, err := qtx.MFASetDefaultFactor(ctx, db.MFASetDefaultFactorParams{UserID: userID, ID: factorID}); err != nil {
		return err
	}
	_ = selected // existence check only; per-factor data is not mirrored to settings (#125)
	return tx.Commit(ctx)
}

// Get2FASettings retrieves a user's 2FA settings
func (s *Engine) Get2FASettings(ctx context.Context, userID string) (*authflow.TwoFactorSettings, error) {
	if s.pg == nil {
		return nil, fmt.Errorf("postgres not configured")
	}

	return s.get2FASettings(ctx, s.q, userID)
}

func (s *Engine) get2FASettings(ctx context.Context, q *db.Queries, userID string) (*authflow.TwoFactorSettings, error) {
	row, err := q.MFASettingsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	// 2FA is on while the account has a factor; the displayed
	// method/phone/secret are the default factor's.
	settings := &authflow.TwoFactorSettings{
		UserID:      row.UserID,
		BackupCodes: row.BackupCodes,
		CreatedAt:   row.CreatedAt,
		UpdatedAt:   row.UpdatedAt,
	}
	factors, err := s.list2FAFactors(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	settings.Factors, settings.Enabled = factors, len(factors) > 0
	for _, factor := range factors {
		if factor.IsDefault {
			settings.Method = factor.Method
			settings.PhoneNumber = factor.PhoneNumber
			settings.TOTPSecret = factor.TOTPSecret
			settings.LastTOTPStep = factor.LastTOTPStep
			break
		}
	}
	return settings, nil
}

func (s *Engine) listUser2FAFactors(ctx context.Context, userID string) ([]authflow.MFAFactor, error) {
	if s.pg == nil {
		return nil, fmt.Errorf("postgres not configured")
	}
	return s.list2FAFactors(ctx, s.q, userID)
}

func (s *Engine) list2FAFactors(ctx context.Context, q *db.Queries, userID string) ([]authflow.MFAFactor, error) {
	rows, err := q.MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]authflow.MFAFactor, 0, len(rows))
	for _, row := range rows {
		out = append(out, twoFactorFactorFromFields(row))
	}
	return out, nil
}

func (s *Engine) send2FACodeForFactor(ctx context.Context, userID, sessionID string, factor authflow.MFAFactor) (string, error) {
	if !factor.Enabled {
		return "", fmt.Errorf("2FA not enabled")
	}
	if factor.Method == "totp" {
		return "authenticator app", nil
	}
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return "", err
	}

	return s.send2FACodeForUser(ctx, user, sessionID, factor)
}

// send2FACodeForUser sends a code for factor to the destination pinned at its
// enrollment (never the account's current address), stored under scope: the
// login proof, step-up session or device-key ceremony it answers.
func (s *Engine) send2FACodeForUser(ctx context.Context, user *db.User, scope string, factor authflow.MFAFactor) (string, error) {
	userID := user.ID
	language := ""
	if user.PreferredLanguage != nil {
		language = *user.PreferredLanguage
	}
	if factor.Method == "totp" {
		return "authenticator app", nil
	}
	if strings.TrimSpace(scope) == "" {
		return "", fmt.Errorf("2FA code scope required")
	}
	code := secret.Digits(6)
	hash := secret.Hash(code)

	var destination string
	if factor.Method == "email" {
		if factor.Email == nil {
			return "", fmt.Errorf("no email address pinned to the email factor")
		}
		destination = *factor.Email
	} else { // sms
		if factor.PhoneNumber == nil {
			return "", fmt.Errorf("no phone number configured for SMS 2FA")
		}
		destination = *factor.PhoneNumber
	}

	if !s.useEphemeralStore() {
		return "", fmt.Errorf("ephemeral store not configured")
	}
	if err := s.storeMFAStepUpCode(ctx, userID, scope, hash, factor.Method, destination); err != nil {
		return "", err
	}

	language = s.messageLanguage(ctx, language)
	if factor.Method == "email" {
		if s.email != nil {
			if err := s.sendEmail(ctx, destination, note{kind: iam.MessageLoginCode, userID: userID, username: deref(user.Username), lang: language,
				code: code, expires: time.Now().Add(twoFactorCodeTTL)}); err != nil {
				return "", err
			}
		} else {
			return "", errEmailNotConfigured
		}
	} else { // sms
		if s.sms != nil {
			if err := s.sendSMS(ctx, destination, note{kind: iam.MessageLoginCode, userID: userID, username: deref(user.Username), lang: language,
				code: code, expires: time.Now().Add(twoFactorCodeTTL)}); err != nil {
				return "", err
			}
		} else {
			return "", errSMSNotConfigured
		}
	}
	return destination, nil
}

// Send2FAStepUpCode sends a step-up code to the account's factor factorID
// (its default factor when empty); an authenticator app needs none.
func (s *Engine) Send2FAStepUpCode(ctx context.Context, userID, sessionID, factorID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return jwt.ErrTokenInvalidClaims
	}
	factor, err := s.stepUpFactor(ctx, userID, factorID)
	if err != nil {
		return err
	}
	_, err = s.send2FACodeForFactor(ctx, userID, sessionID, factor)
	return err
}

// Verify2FAStepUpCode checks a step-up code from the account's factor
// factorID (its default factor when empty).
func (s *Engine) Verify2FAStepUpCode(ctx context.Context, userID, sessionID, factorID, code string) (bool, error) {
	if strings.TrimSpace(sessionID) == "" {
		return false, jwt.ErrTokenInvalidClaims
	}
	factor, err := s.stepUpFactor(ctx, userID, factorID)
	if err != nil {
		return false, err
	}
	return s.verifyStepUpForFactor(ctx, userID, sessionID, code, factor)
}

// verifyStepUpForFactor is the shared step-up verify tail once the factor is
// resolved: TOTP verifies inline, everything else consumes
// the session-scoped code from the ephemeral store.
func (s *Engine) verifyStepUpForFactor(ctx context.Context, userID, sessionID, code string, factor authflow.MFAFactor) (bool, error) {
	if factor.Method == "totp" {
		return s.verifyTOTPFactorCode(ctx, factor, code)
	}
	if !s.useEphemeralStore() {
		return false, fmt.Errorf("ephemeral store not configured")
	}
	return s.consumeMFAStepUpCode(ctx, userID, sessionID, secret.Hash(code), factor.Method)
}

func (s *Engine) verifyTOTPFactorCode(ctx context.Context, factor authflow.MFAFactor, code string) (bool, error) {
	return s.verifyTOTPFactorCodeOn(ctx, s.q, factor, code)
}

func (s *Engine) verifyTOTPFactorCodeOn(ctx context.Context, q *db.Queries, factor authflow.MFAFactor, code string) (bool, error) {
	secret, err := s.decryptTOTPSecret(factor.TOTPSecret)
	if err != nil {
		return false, err
	}
	step, ok, err := matchingTOTPStep(secret, code, time.Now())
	if err != nil || !ok {
		return false, err
	}
	if strings.TrimSpace(factor.ID) == "" {
		return false, fmt.Errorf("totp factor has no id")
	}
	rows, err := q.MFAConsumeFactorTOTPStep(ctx, db.MFAConsumeFactorTOTPStepParams{ID: factor.ID, UserID: factor.UserID, Step: &step})
	return rows > 0, err
}

// VerifyBackupCode verifies a 2FA backup code for account recovery.
// On success, removes the used backup code from the user's backup codes.
func (s *Engine) VerifyBackupCode(ctx context.Context, userID, backupCode string) (bool, error) {
	return s.verifyBackupCode(ctx, s.q, userID, backupCode)
}

func (s *Engine) verifyBackupCode(ctx context.Context, q *db.Queries, userID, backupCode string) (bool, error) {
	if s.pg == nil {
		return false, fmt.Errorf("postgres not configured")
	}

	// Atomic single-use consume in one statement: the DB removes the hashed code
	// and reports whether THIS call was the one that removed it. This replaces the
	// former read-filter-rewrite, which let two concurrent submissions of the same
	// code both succeed. Recovery rows are removed with the account's final
	// code factor/passkey, so a detached code set never becomes a credential.
	hash := secret.Hash(normalizeBackupCode(backupCode))
	rows, err := q.MFAConsumeBackupCode(ctx, db.MFAConsumeBackupCodeParams{CodeHash: hash, UserID: userID})
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}

// RegenerateBackupCodes generates new backup codes for a user (invalidating old ones).
// Returns the plaintext codes (caller must show these to user ONCE).
func (s *Engine) RegenerateBackupCodes(ctx context.Context, userID string) ([]string, error) {
	return s.regenerateRecoveryCodes(ctx, userID, "")
}

// stepUpFactor is the account's factor factorID, or its default factor when
// factorID is empty; not_found when it holds no such factor.
func (s *Engine) stepUpFactor(ctx context.Context, userID, factorID string) (authflow.MFAFactor, error) {
	factors, err := s.listUser2FAFactors(ctx, userID)
	if err != nil {
		return authflow.MFAFactor{}, err
	}
	factorID = strings.TrimSpace(factorID)
	required, err := s.userRequiresMFA(ctx, s.pg, userID)
	if err != nil {
		return authflow.MFAFactor{}, err
	}
	if required {
		factors = slices.DeleteFunc(factors, func(f authflow.MFAFactor) bool { return !strongFactorMethod(f.Method) })
	}
	for _, f := range factors {
		if factorID == f.ID || factorID == "" && f.IsDefault {
			return f, nil
		}
	}
	if factorID == "" && len(factors) > 0 {
		return factors[0], nil
	}
	return authflow.MFAFactor{}, errFactorNotFound
}

func twoFactorFactorFromFields(row db.MfaFactor) authflow.MFAFactor {
	return authflow.MFAFactor{
		ID:           row.ID,
		UserID:       row.UserID,
		Method:       row.Method,
		PhoneNumber:  row.PhoneNumber,
		Email:        row.Email,
		TOTPSecret:   row.TotpSecret,
		LastTOTPStep: row.LastTotpStep,
		IsDefault:    row.IsDefault,
		Enabled:      true, // #125: a factor row existing IS the enabled state
		CreatedAt:    row.CreatedAt,
		UpdatedAt:    row.UpdatedAt,
	}
}

// backupCodeAlphabet is uppercase alphanumerics without the ambiguous 0, 1,
// I and O.
const backupCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// backupCodeLen symbols of the 32-symbol alphabet carry 80 bits, beyond an
// offline search of their unsalted digests.
const backupCodeLen = 16

// generateBackupCodes shows each code in groups of four; the digest is of
// its symbols alone.
func generateBackupCodes() (plaintextCodes, hashedCodes []string) {
	plaintextCodes = make([]string, 10)
	hashedCodes = make([]string, 10)
	for i := 0; i < 10; i++ {
		code := secret.Code(backupCodeLen, backupCodeAlphabet)
		plaintextCodes[i] = code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:]
		hashedCodes[i] = secret.Hash(code)
	}
	return plaintextCodes, hashedCodes
}

// normalizeBackupCode drops separators and case, so a code typed as shown,
// or without its dashes, finds its digest.
func normalizeBackupCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, code)
}

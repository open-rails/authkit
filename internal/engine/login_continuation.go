package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/secret"
)

// loginProof is server-owned first-factor provenance. One current record per
// account bounds state; the nonce and exact-value claim distinguish issuances.
type loginProof struct {
	DeletionID      string `json:"deletion_id,omitempty"`
	SessionID       string `json:"session_id,omitempty"`
	ProviderIssuer  string `json:"provider_issuer,omitempty"`
	ProviderID      string `json:"provider_id,omitempty"`
	ProviderSubject string `json:"provider_subject,omitempty"`
	PasskeyID       string `json:"passkey_id,omitempty"`
	nonce           string
	ReturnTo        string `json:"return_to,omitempty"`
	// Created: this sign-in's first factor created the account; the finished
	// sign-in reports it after a second factor or an enrollment too.
	Created         bool              `json:"created,omitempty"`
	Input           loginSessionInput `json:"input"`
	Version         int64             `json:"version"`
	Issuer          string            `json:"issuer"`
	AuthenticatedAt time.Time         `json:"authenticated_at"`
	NonceHash       string            `json:"nonce_hash"`
	Enrollment      bool              `json:"enrollment"`
	StrongMFA       bool              `json:"strong_mfa,omitempty"`
	// DeviceCode: the sign-in waits on a new-device code (Config.SignIn).
	DeviceCode bool `json:"device_code,omitempty"`
	// DeviceKey: a device-key enrollment, which finishes itself once restored.
	DeviceKey bool `json:"device_key,omitempty"`
	expected  []byte
}

func (s *Engine) loadLoginProof(ctx context.Context, userID, nonce string) (loginProof, error) {
	var proof loginProof
	raw, ok, err := s.ephemReadJSON(ctx, keyTwoFactorChallenge+userID, &proof)
	if err != nil {
		return proof, err
	}
	if !ok || nonce == "" || proof.Version <= 0 || proof.Input.UserID != userID || proof.Issuer != s.cfg.Issuer || !secret.Equal(proof.NonceHash, secret.Hash(nonce)) || proof.AuthenticatedAt.IsZero() || proof.AuthenticatedAt.After(time.Now().Add(time.Minute)) || time.Since(proof.AuthenticatedAt) > 10*time.Minute {
		return proof, authflow.ErrProofUnverifiable
	}
	proof.expected = raw
	proof.nonce = nonce
	return proof, nil
}

func independentFactor(proof loginProof, factor authflow.MFAFactor) bool {
	return !hasAuthMethod(proof.Input.AuthMethods, factor.Method) || (factor.Method != "email" && factor.Method != "sms")
}

func (s *Engine) loginFactors(proof loginProof, settings *authflow.TwoFactorSettings) []authflow.MFAFactor {
	var factors []authflow.MFAFactor
	if settings == nil || !settings.Enabled {
		return factors
	}
	for _, f := range settings.Factors {
		if f.Enabled && (!proof.StrongMFA || strongFactorMethod(f.Method)) && s.twoFactorMethodAvailable(f.Method) && independentFactor(proof, f) {
			factors = append(factors, f)
		}
	}
	return factors
}

func (s *Engine) finishFirstFactor(ctx context.Context, proof loginProof) (authflow.LoginOutcome, error) {
	if proof.Version <= 0 || len(proof.Input.AuthMethods) == 0 {
		return authflow.LoginOutcome{}, authflow.ErrProofUnverifiable
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	defer tx.Rollback(ctx)
	return s.finishFirstFactorTx(ctx, tx, proof)
}

// The caller may insert a newly proved credential under this same account
// lock; claiming the pending proof and committing the session remain one flow.
func (s *Engine) finishFirstFactorTx(ctx context.Context, tx pgx.Tx, proof loginProof) (authflow.LoginOutcome, error) {
	if proof.Version <= 0 || len(proof.Input.AuthMethods) == 0 {
		return authflow.LoginOutcome{}, authflow.ErrProofUnverifiable
	}
	q := s.qtx(tx)
	user, err := s.lockAuthenticationAccount(ctx, q, proof.Input.UserID, proof.Version, proof.SessionID == "")
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := s.bindRecoveryGeneration(ctx, tx, user, &proof); err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := s.validateLoginProofSource(ctx, tx, proof); err != nil {
		return authflow.LoginOutcome{}, err
	}
	settings, settingsErr := s.get2FASettings(ctx, q, user.ID)
	required, err := s.userRequiresMFA(ctx, tx, user.ID)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	proof.StrongMFA = required
	if required {
		settings = policyFactorSettings(settings)
	}
	status, statusErr := s.mfaStatusWith(settings, settingsErr)
	if statusErr != nil {
		return authflow.LoginOutcome{}, statusErr
	}
	if len(proof.expected) > 0 {
		if err := s.claimProof(ctx, keyTwoFactorChallenge+user.ID, proof.expected); err != nil {
			return authflow.LoginOutcome{}, err
		}
	}
	// Enrollment/challenge selection is shared by password, passwordless and
	// providers. A verified UV passkey has already completed MFA itself.
	completedMFA := hasAuthMethod(proof.Input.AuthMethods, "mfa") && (!required || policyMFAProof(proof.Input.AuthMethods))
	needsChallenge := s.TwoFactorEnabled() && status.Enabled && status.Satisfied && !completedMFA
	var (
		passkeyLoaded bool
		hasAnyPasskey bool
	)
	loadPasskey := func() (bool, error) {
		if !passkeyLoaded {
			var err error
			hasAnyPasskey, err = s.holdsAnyPasskey(ctx, tx, user.ID)
			if err != nil {
				return false, err
			}
			passkeyLoaded = true
		}
		return hasAnyPasskey, nil
	}
	if required && !completedMFA && !needsChallenge {
		available, err := recoveryCodesAvailable(settings, settingsErr)
		if err != nil {
			return authflow.LoginOutcome{}, err
		}
		if available {
			held, err := loadPasskey()
			if err != nil {
				return authflow.LoginOutcome{}, err
			}
			needsChallenge = held
		}
	}
	// A new sign-in passes the sign-in limits; a session's own continuation
	// and an account recovery do not.
	if proof.SessionID == "" && proof.DeletionID == "" {
		if proof.Input.Device == (authflow.SignInDevice{}) {
			proof.Input.Device = authflow.SignInDeviceFrom(ctx)
		}
		phoneOnly, err := s.phoneOnly(ctx, tx, user)
		if err != nil {
			return authflow.LoginOutcome{}, err
		}
		admitted, err := s.admitSignIn(ctx, user.ID, proof.Input, needsChallenge, phoneOnly)
		if err != nil {
			return authflow.LoginOutcome{}, err
		}
		if admitted.needsCode {
			return s.challengeNewDevice(ctx, user, proof, admitted.refused)
		}
		// Kept through a second factor or an enrollment, which sees the
		// device known.
		proof.Input.NewDevice = proof.Input.NewDevice || admitted.newBrowser
	}
	proof.DeviceCode = false
	policyEnrolled := false
	if s.TwoFactorEnabled() && required && !(hasAuthMethod(proof.Input.AuthMethods, "swk") && hasAuthMethod(proof.Input.AuthMethods, "mfa")) {
		policyEnrolled = s.hasStrongConfiguredFactor(settings)
		if !policyEnrolled && s.PasskeysEnabled() {
			held, err := loadPasskey()
			if err != nil {
				return authflow.LoginOutcome{}, err
			}
			policyEnrolled = held
		}
	}
	gateErr := evaluateMFAPolicy(mfaPolicyState{
		TwoFactorEnabled: s.TwoFactorEnabled(),
		Required:         required,
		PolicyEnrolled:   policyEnrolled,
		StatusEnabled:    status.Enabled,
		StatusSatisfied:  status.Satisfied,
		AuthMethods:      proof.Input.AuthMethods,
	}).err()
	tenant, _ := iam.ParseTenantID(user.TenantID)
	out := authflow.LoginOutcome{TenantID: tenant, UserID: user.ID, ReturnTo: proof.ReturnTo, Created: proof.Created}
	if needsChallenge || gateErr != nil {
		// Enrollment JWTs authorize account mutations. A deleted account may
		// complete an existing factor, but never receives an enrollment token.
		if proof.DeletionID != "" && !needsChallenge {
			return authflow.LoginOutcome{}, gateErr
		}
		// An account holding a passkey proves MFA with it; a weaker first
		// factor never enrolls a new second factor over it (P7).
		if !needsChallenge {
			if held, err := loadPasskey(); err != nil || held {
				if err == nil {
					err = errmodel.ErrPasskeyRequired
				}
				return authflow.LoginOutcome{}, err
			}
		}
		nonce := secret.Token(32)
		proof.NonceHash = secret.Hash(nonce)
		proof.Issuer = s.cfg.Issuer
		proof.Enrollment = !needsChallenge
		if proof.AuthenticatedAt.IsZero() {
			proof.AuthenticatedAt = time.Now().UTC()
		}
		if err := s.ephemSetJSON(ctx, keyTwoFactorChallenge+user.ID, proof, 10*time.Minute); err != nil {
			return authflow.LoginOutcome{}, err
		}
		if err := s.rememberProofRoute(ctx, "login-challenge", proof.NonceHash, 10*time.Minute); err != nil {
			return authflow.LoginOutcome{}, err
		}
		if needsChallenge {
			out.Kind = authflow.LoginTwoFactorRequired
			out.Challenge, err = s.sendLoginFactor(ctx, user, proof, nonce, settings, "")
			if err != nil {
				return authflow.LoginOutcome{}, err
			}
		} else {
			out.Kind = authflow.LoginTwoFAEnrollmentRequired
			for _, method := range s.TwoFactorMethods() {
				if method != iam.TwoFactorEmail && independentFactor(proof, authflow.MFAFactor{Method: string(method)}) {
					out.AllowedMethods = append(out.AllowedMethods, method)
				}
			}
			authTime, amr, acr := (authflow.SessionFreshness{LastAuthenticatedAt: proof.AuthenticatedAt, AuthMethods: proof.Input.AuthMethods}).AssuranceClaims(false)
			// Bound to the sign-in's DPoP key, so the session the enrollment
			// finishes is bound to it too.
			extra := map[string]any{"2fa_enrollment": true}
			if jkt := authflow.DPoPKey(ctx); jkt != "" {
				extra["cnf"] = map[string]any{jose.JWKThumbprintMember: jkt}
			}
			token, expires, err := s.mintAccessTokenForUserWithAssurance(ctx, s.q, user, &status, extra, 10*time.Minute, &accessTokenAssurance{AuthTime: authTime, AMR: amr, ACR: acr, JTI: nonce})
			if err != nil {
				return authflow.LoginOutcome{}, err
			}
			tokens := authflow.NewTokenSet(token, "", expires)
			out.Enrollment = &tokens
		}
		if err := tx.Commit(ctx); err != nil {
			return authflow.LoginOutcome{}, err
		}
		return out, nil
	}
	if proof.SessionID != "" && !completedMFA {
		return authflow.LoginOutcome{}, errmodel.ErrStepUpRequired
	}
	if proof.DeletionID != "" {
		return s.finishRecoveryProof(ctx, tx, proof)
	}
	session, _, evicted, err := s.issueLoginSessionTx(ctx, q, user, status, proof.Input)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authflow.LoginOutcome{}, err
	}
	s.logSessionEvictions(ctx, user.ID, evicted)
	s.logSessionCreated(ctx, user.ID, proof.Input.Event, session.SessionID, nullable(proof.Input.IP), nullable(proof.Input.UserAgent))
	s.notifyNewSignIn(ctx, user, proof.Input)
	out.Kind = authflow.LoginSessionIssued
	out.Session = &session
	return out, nil
}

// Enrollment protection is account-wide even when another app uses a
// different RP. A password cannot add a new key over an existing MFA key.
func (s *Engine) holdsAnyPasskey(ctx context.Context, q db.DBTX, userID string) (bool, error) {
	return db.New(q).PasskeyExistsByUser(ctx, userID)
}

// holdsPasskey reports whether the account has a live passkey for this
// relying party. Registration demands user verification, so each one signs in
// with MFA.
func (s *Engine) holdsPasskey(ctx context.Context, q db.DBTX, userID string) (bool, error) {
	if !s.PasskeysEnabled() {
		return false, nil
	}
	return db.New(q).PasskeyExistsForRP(ctx, db.PasskeyExistsForRPParams{UserID: userID, Rpid: s.passkeys.ID})
}

func (s *Engine) sendLoginFactor(ctx context.Context, user *db.User, proof loginProof, nonce string, settings *authflow.TwoFactorSettings, factorID string) (*authflow.TwoFactorChallenge, error) {
	factors := s.loginFactors(proof, settings)
	var selected *authflow.MFAFactor
	for i := range factors {
		if factorID != "" {
			if factors[i].ID == factorID {
				selected = &factors[i]
				break
			}
		} else if selected == nil || factors[i].IsDefault {
			selected = &factors[i]
		}
	}
	if selected == nil {
		if factorID != "" || settings == nil || len(settings.BackupCodes) == 0 {
			return nil, errmodel.ErrInvalidCode
		}
		return &authflow.TwoFactorChallenge{Method: "backup_code", Challenge: nonce, Factors: factors}, nil
	}
	destination, err := s.send2FACodeForUser(ctx, user, "login:"+proof.NonceHash, *selected)
	if err != nil {
		return nil, err
	}
	return &authflow.TwoFactorChallenge{Method: selected.Method, Destination: destination, Challenge: nonce, Factor: *selected, Factors: factors}, nil
}

// ResendLoginChallenge changes the selected independent factor while retaining
// the first-factor proof and its original expiry.
func (s *Engine) ResendLoginChallenge(ctx context.Context, userID, nonce, factorID string) (*authflow.TwoFactorChallenge, error) {
	var routeErr error
	ctx, routeErr = s.proofContext(ctx, "login-challenge", secret.Hash(nonce))
	if routeErr != nil {
		return nil, routeErr
	}
	proof, err := s.loadLoginProof(ctx, userID, nonce)
	if err != nil || proof.Enrollment || proof.DeviceCode {
		return nil, authflow.ErrProofUnverifiable
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	q := s.qtx(tx)
	user, err := s.lockAuthenticationAccount(ctx, q, userID, proof.Version, proof.DeletionID != "")
	if err != nil {
		return nil, err
	}
	if err := s.bindRecoveryGeneration(ctx, tx, user, &proof); err != nil {
		return nil, err
	}
	proof, err = s.loadLoginProof(ctx, userID, nonce)
	if err != nil {
		return nil, err
	}
	if err := s.validateLoginProofSource(ctx, tx, proof); err != nil {
		return nil, err
	}
	settings, err := s.get2FASettings(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	// A role or per-account policy may have tightened since this challenge
	// was issued. A stale email challenge must not remain a strong option.
	proof.StrongMFA, err = s.userRequiresMFA(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	return s.sendLoginFactor(ctx, user, proof, nonce, settings, factorID)
}

// CompleteLoginChallenge gives one current first-factor grant one successful
// second-factor completion and commits its session while holding the account lock.
func (s *Engine) CompleteLoginChallenge(ctx context.Context, in authflow.LoginChallengeInput) (authflow.LoginOutcome, error) {
	var routeErr error
	ctx, routeErr = s.proofContext(ctx, "login-challenge", secret.Hash(in.Challenge))
	if routeErr != nil {
		return authflow.LoginOutcome{}, routeErr
	}
	proof, err := s.loadLoginProof(ctx, in.UserID, in.Challenge)
	if err != nil || proof.Enrollment || proof.DeviceCode {
		return authflow.LoginOutcome{}, authflow.ErrProofUnverifiable
	}
	if err := s.chargeLoginProofAttempt(ctx, proof); err != nil {
		return authflow.LoginOutcome{}, err
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	defer tx.Rollback(ctx)
	q := s.qtx(tx)
	user, err := s.lockAuthenticationAccount(ctx, q, in.UserID, proof.Version, proof.DeletionID != "")
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := s.bindRecoveryGeneration(ctx, tx, user, &proof); err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := s.validateLoginProofSource(ctx, tx, proof); err != nil {
		return authflow.LoginOutcome{}, err
	}
	proof, err = s.loadLoginProof(ctx, in.UserID, in.Challenge)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	settings, err := s.get2FASettings(ctx, q, in.UserID)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	proof.StrongMFA, err = s.userRequiresMFA(ctx, tx, in.UserID)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	method := "backup_code"
	var valid bool
	if in.BackupCode {
		valid, err = s.verifyBackupCode(ctx, q, in.UserID, strings.TrimSpace(in.Code))
	} else {
		factors := s.loginFactors(proof, settings)
		var selected *authflow.MFAFactor
		for i := range factors {
			if in.FactorID != "" {
				if factors[i].ID == in.FactorID {
					selected = &factors[i]
					break
				}
			} else if selected == nil || factors[i].IsDefault {
				selected = &factors[i]
			}
		}
		if selected == nil {
			return authflow.LoginOutcome{}, errmodel.ErrInvalidCode
		}
		method = selected.Method
		if method == "totp" {
			valid, err = s.verifyTOTPFactorCodeOn(ctx, q, *selected, in.Code)
		} else {
			valid, err = s.consumeMFAStepUpCode(ctx, in.UserID, "login:"+proof.NonceHash, secret.Hash(in.Code), method)
		}
	}
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if !valid {
		return authflow.LoginOutcome{}, errmodel.ErrInvalidCode
	}
	methods := append(append([]string(nil), proof.Input.AuthMethods...), method, "otp", "mfa")
	proof.Input.AuthMethods = authflow.NormalizeAuthMethods(methods)
	proof.Input.IP = in.IP
	proof.Input.UserAgent = in.UserAgent
	status, err := s.mfaStatusWith(settings, nil)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if method == "backup_code" {
		status.Satisfied = true
	}
	if err := s.requireSessionMFAStateOn(ctx, tx, in.UserID, proof.Input.AuthMethods, status, nil); err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := s.claimProof(ctx, keyTwoFactorChallenge+in.UserID, proof.expected); err != nil {
		return authflow.LoginOutcome{}, err
	}
	if proof.DeletionID != "" {
		return s.finishRecoveryProof(ctx, tx, proof)
	}
	session, _, evicted, err := s.issueLoginSessionTx(ctx, q, user, status, proof.Input)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authflow.LoginOutcome{}, err
	}
	s.logSessionEvictions(ctx, user.ID, evicted)
	s.logSessionCreated(ctx, user.ID, proof.Input.Event, session.SessionID, nullable(in.IP), nullable(in.UserAgent))
	s.notifyNewSignIn(ctx, user, proof.Input)
	tenant, _ := iam.ParseTenantID(user.TenantID)
	return authflow.LoginOutcome{TenantID: tenant, Kind: authflow.LoginSessionIssued, UserID: user.ID, Session: &session, ReturnTo: proof.ReturnTo}, nil
}

func (s *Engine) authorizeLoginEnrollment(ctx context.Context, in authflow.TwoFactorEnrollInput) (*loginProof, error) {
	if in.Mode != authflow.FirstFactorOnly {
		return nil, nil
	}
	proof, err := s.loadLoginProof(ctx, in.UserID, in.LoginChallenge)
	if err != nil || !proof.Enrollment {
		return nil, authflow.ErrProofUnverifiable
	}
	version, err := s.q.UserCredentialVersion(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	if version.CredentialVersion != proof.Version {
		return nil, authflow.ErrProofUnverifiable
	}
	if err := s.validateLoginProofSource(ctx, s.pg, proof); err != nil {
		return nil, err
	}
	if strings.EqualFold(strings.TrimSpace(in.Method), "email") && (version.Email == nil || strings.TrimSpace(*version.Email) == "") {
		return nil, errmodel.ErrInvalidTwoFAMethod
	}
	if !independentFactor(proof, authflow.MFAFactor{Method: strings.ToLower(strings.TrimSpace(in.Method))}) {
		return nil, errmodel.ErrInvalidTwoFAMethod
	}
	return &proof, nil
}

func (s *Engine) completeFactorEnrollment(ctx context.Context, proof *loginProof, in authflow.TwoFactorEnrollInput, out authflow.TwoFactorEnrollOutcome) (authflow.TwoFactorEnrollOutcome, error) {
	if proof == nil {
		return out, nil
	}
	p := *proof
	if out.Method == "totp" || out.Method == "sms" || out.Method == "email" {
		p.Input.AuthMethods = append(append([]string(nil), p.Input.AuthMethods...), out.Method, "otp", "mfa")
	}
	p.Input.UserAgent = in.UserAgent
	p.Input.IP = in.IP
	login, err := s.finishFirstFactor(ctx, p)
	if err != nil {
		return authflow.TwoFactorEnrollOutcome{}, err
	}
	out.Login = &login
	return out, nil
}

func (s *Engine) validateLoginProofSource(ctx context.Context, source db.DBTX, proof loginProof) error {
	q := db.New(source)
	if proof.ProviderIssuer != "" {
		if proof.ProviderID == "" {
			return authflow.ErrProofUnverifiable
		}
		_, err := q.UserProviderProofSource(ctx, db.UserProviderProofSourceParams{ID: proof.ProviderID, UserID: proof.Input.UserID, Issuer: proof.ProviderIssuer, Subject: proof.ProviderSubject})
		if errors.Is(err, pgx.ErrNoRows) {
			return authflow.ErrProofUnverifiable
		}
		if err != nil {
			return err
		}
	}
	if proof.PasskeyID != "" {
		_, err := q.PasskeyLiveForUpdate(ctx, db.PasskeyLiveForUpdateParams{ID: proof.PasskeyID, UserID: proof.Input.UserID})
		if errors.Is(err, pgx.ErrNoRows) {
			return authflow.ErrProofUnverifiable
		}
		if err != nil {
			return err
		}
	}
	if proof.SessionID != "" {
		_, err := q.SessionFreshSinceForUpdate(ctx, db.SessionFreshSinceForUpdateParams{UserID: proof.Input.UserID, SessionID: proof.SessionID, Issuer: s.cfg.Issuer})
		if errors.Is(err, pgx.ErrNoRows) {
			return authflow.ErrProofUnverifiable
		}
		return err
	}
	return nil
}

// ContinueRefreshMFA is called only after validating the refresh credential.
// An old session must repeat a first factor before sensitive factor enrollment.
func (s *Engine) ContinueRefreshMFA(ctx context.Context, userID, sessionID string) (authflow.LoginOutcome, error) {
	fresh, err := s.SessionFreshness(ctx, userID, sessionID, time.Now())
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if time.Since(fresh.LastAuthenticatedAt) > 10*time.Minute {
		return authflow.LoginOutcome{Kind: authflow.LoginReauthenticationRequired, UserID: userID}, nil
	}
	version, err := s.q.UserCredentialVersion(ctx, userID)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	return s.finishFirstFactor(ctx, loginProof{Version: version.CredentialVersion, AuthenticatedAt: fresh.LastAuthenticatedAt, SessionID: sessionID, Input: loginSessionInput{UserID: userID, AuthMethods: fresh.AuthMethods, Event: "refresh_mfa"}})
}

const (
	maxLoginProofAttempts  = 10
	maxUserSecondFactorTry = 60
	keyLoginProofAttempts  = "2fa:proof-attempts:" // +<userID>:<nonce hash>
	keyUserSecondFactorTry = "2fa:user-attempts:"  // +<userID>
)

// chargeLoginProofAttempt bounds second-factor guessing (ak#392). Only a holder
// of a live first-factor proof reaches it, so strangers cannot exhaust a user's
// budget. Each proof allows maxLoginProofAttempts completions across every
// factor and resend, then is burned; each account allows maxUserSecondFactorTry
// per hour across proofs. A store error fails closed.
func (s *Engine) chargeLoginProofAttempt(ctx context.Context, proof loginProof) error {
	userID := proof.Input.UserID
	n, err := s.ephemIncr(ctx, keyLoginProofAttempts+userID+":"+proof.NonceHash, twoFactorCodeTTL)
	if err != nil || n > maxLoginProofAttempts {
		_ = s.claimProof(ctx, keyTwoFactorChallenge+userID, proof.expected)
		return authflow.ErrProofUnverifiable
	}
	n, err = s.ephemIncr(ctx, keyUserSecondFactorTry+userID, time.Hour)
	if err != nil || n > maxUserSecondFactorTry {
		return authflow.ErrProofUnverifiable
	}
	return nil
}

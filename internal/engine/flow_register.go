package engine

// Unified registration as ONE engine decision (ak#318): identifier
// classification, password/username validation, the verification policy,
// conflict checks, the pending-registration write (which sends the code) and
// the session issue when no verification is pending.

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/password"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/internal/secret"
)

// Register runs the registration decision tree. Input problems come back as
// the validation errors (ValidationErrorCode) and the sentinels
// ErrInvalidIdentifier / ErrEmailInUse / ErrPhoneInUse / ErrUsernameInUse /
// ErrRegistrationDisabled / ErrEmailUnavailable /
// ErrSMSUnavailable; engine failures carry a stage prefix
// and, for sends, the delivery sentinel. When verification is required, an
// email or phone that an account holds answers like a free one and its owner
// is notified (registerTakenContact); ErrEmailInUse and ErrPhoneInUse then
// only mean a pending sign-up holds it.
//
// A presented invitation must be live (presentedInvite). It registers at once
// where no code can be sent, the contact unproven, and an emailed one
// registered at its own address proves it.
func (s *Engine) Register(ctx context.Context, in authflow.RegisterInput) (authflow.RegisterOutcome, error) {
	if token := strings.TrimSpace(in.AccountInviteToken); token != "" {
		var err error
		ctx, err = s.proofContext(ctx, "invitation", secret.Hash(token))
		if err != nil {
			return authflow.RegisterOutcome{}, err
		}
	}
	if s.cfg.Registration == iam.RegistrationModeClosed {
		return authflow.RegisterOutcome{}, errmodel.ErrRegistrationDisabled
	}
	language, err := authflow.NormalizePreferredLanguage(in.PreferredLanguage)
	if err != nil {
		return authflow.RegisterOutcome{}, err
	}
	in.PreferredLanguage = language
	identifier := strings.TrimSpace(in.Identifier)
	username := strings.TrimSpace(in.Username)
	if identifier == "" || username == "" {
		return authflow.RegisterOutcome{}, errmodel.ErrInvalidIdentifier
	}
	agreements, err := s.acceptable(in.Agreements)
	if err != nil {
		return authflow.RegisterOutcome{}, err
	}
	if err := s.requireRegistrationAgreements(agreements); err != nil {
		return authflow.RegisterOutcome{}, err
	}
	// What the input alone decides comes before the breach check and lookups.
	if err := s.ValidateUsername(username); err != nil {
		return authflow.RegisterOutcome{}, err
	}
	isPhone := contact.ValidatePhone(identifier) == nil
	isEmail := contact.ValidateEmail(identifier) == nil
	if isPhone == isEmail {
		return authflow.RegisterOutcome{}, errmodel.ErrInvalidIdentifier
	}
	if err := s.ValidatePasswordContext(ctx, in.Password, username, identifier); err != nil {
		return authflow.RegisterOutcome{}, err
	}
	if _, err := s.ValidateUsernameForRegistration(ctx, username); err != nil {
		if authflow.ValidationErrorCode(err) != "" {
			return authflow.RegisterOutcome{}, err
		}
		return authflow.RegisterOutcome{}, stageErr("validate_username", err)
	}
	// Before the password is hashed, so a dead code costs one read.
	invite, err := s.presentedInvite(ctx, in.AccountInviteToken)
	if err != nil {
		return authflow.RegisterOutcome{}, err
	}
	phc, err := password.HashArgon2id(ctx, in.Password)
	if err != nil {
		return authflow.RegisterOutcome{}, stageErr("hash_password", err)
	}
	requiresVerification := s.registrationVerificationRequired()

	ctx = contextWithAccountRegistrationInviteToken(ctx, in.AccountInviteToken)
	ctx = contextWithRegistrationAgreements(ctx, agreements)

	ch := s.registrationChannel(isPhone, identifier, invite)
	// An emailed invitation proves its own address; any invitation admits a
	// sign-up no code can reach.
	verify := requiresVerification && !ch.inviteProves && (invite == nil || ch.available())
	if verify && !ch.available() {
		return authflow.RegisterOutcome{}, ch.unavailableErr
	}
	contactTaken, usernameTaken, err := ch.checkConflict(ctx, ch.target, username)
	if err != nil {
		return authflow.RegisterOutcome{}, stageErr(ch.conflictStage, err)
	}
	if usernameTaken {
		return authflow.RegisterOutcome{}, iam.ErrUsernameInUse
	}
	out := authflow.RegisterOutcome{Username: username}
	ch.applyOutcome(&out, ch.target)
	if verify {
		// Every attempt leaves a pending sign-up, taken address or not, so
		// this says nothing about an account.
		if contactTaken && s.pendingChangeTargetTaken(ctx, ch.kind, ch.target) {
			return authflow.RegisterOutcome{}, ch.inUseErr
		}
		out.Kind = ch.verifyKind
		if out.Challenge, err = s.registerPending(ctx, ch.kind, ch.target, username, phc, in.PreferredLanguage, contactTaken); err != nil {
			return authflow.RegisterOutcome{}, registrationErr(ch.sendStage, err)
		}
		return out, nil
	}
	// Signed in at once, a fresh sign-up cannot imitate a taken address.
	if contactTaken {
		return authflow.RegisterOutcome{}, ch.inUseErr
	}
	// Never verified without proof (ak#393): skipping verification only means
	// proof is not required to use the account.
	user := newAccount{Username: username, PasswordHash: phc, HashAlgo: "argon2id"}
	ch.applyNewAccount(&user, ch.target)
	account, err := s.registerAccount(ctx, accountRegistration{User: user, Language: in.PreferredLanguage, InviteToken: in.AccountInviteToken, Agreements: agreements, IP: in.IP, UserAgent: in.UserAgent})
	if err != nil {
		return authflow.RegisterOutcome{}, err
	}
	return s.registeredSession(ctx, in, out, account)
}

type contactRegistrationChannel struct {
	kind            pendingChangeKind
	target          string
	verifyKind      authflow.RegisterOutcomeKind
	unavailableErr  error
	inUseErr        error
	conflictStage   string
	sendStage       string
	available       func() bool
	checkConflict   func(context.Context, string, string) (bool, bool, error)
	inviteProves    bool
	applyOutcome    func(*authflow.RegisterOutcome, string)
	applyNewAccount func(*newAccount, string)
}

func (s *Engine) registrationChannel(isPhone bool, identifier string, invite *signUpInvite) contactRegistrationChannel {
	if isPhone {
		return contactRegistrationChannel{
			kind:            kindRegisterPhone,
			target:          contact.NormalizePhone(identifier),
			verifyKind:      authflow.RegisterVerifyPhone,
			unavailableErr:  errmodel.ErrSMSUnavailable,
			inUseErr:        iam.ErrPhoneInUse,
			conflictStage:   "check_phone_conflict",
			sendStage:       "send_phone_verification",
			available:       s.SMSAvailable,
			checkConflict:   s.CheckPhoneRegistrationConflict,
			applyOutcome:    func(out *authflow.RegisterOutcome, v string) { out.Phone = &v },
			applyNewAccount: func(a *newAccount, v string) { a.PhoneNumber = v },
		}
	}
	email := contact.NormalizeEmail(identifier)
	return contactRegistrationChannel{
		kind:            kindRegisterEmail,
		target:          email,
		verifyKind:      authflow.RegisterVerifyEmail,
		unavailableErr:  errmodel.ErrEmailUnavailable,
		inUseErr:        iam.ErrEmailInUse,
		conflictStage:   "check_email_conflict",
		sendStage:       "send_email_verification",
		available:       s.EmailAvailable,
		checkConflict:   s.CheckPendingRegistrationConflict,
		inviteProves:    invite.proves(email),
		applyOutcome:    func(out *authflow.RegisterOutcome, v string) { out.Email = &v },
		applyNewAccount: func(a *newAccount, v string) { a.Email = v },
	}
}

// registerPending holds a sign-up pending its code and answers the code's
// challenge; taken says an account holds the address. Past the address's send
// quota nothing is stored or sent, and the challenge names nothing.
func (s *Engine) registerPending(ctx context.Context, kind pendingChangeKind, target, username, passwordHash, preferredLanguage string, taken bool) (string, error) {
	if !s.admitCode(ctx, ratelimit.RLRegisterCreateIdentifier, target) {
		return newChallengeHandle(), nil
	}
	if !taken {
		return s.issuePendingRegistration(ctx, kind, target, username, passwordHash, preferredLanguage)
	}
	return newChallengeHandle(), s.registerTakenContact(ctx, kind, target, username, passwordHash, preferredLanguage)
}

// registerTakenContact is a fresh sign-up's pending step for an address an
// account holds. It runs the same admission check and leaves the same pending
// record, so the attempt holds its username, can be abandoned, and recovers by
// its password at sign-in (passwordRejected) like a fresh one. No code is
// sent for it; the account's owner is notified instead.
func (s *Engine) registerTakenContact(ctx context.Context, kind pendingChangeKind, target, username, passwordHash, preferredLanguage string) error {
	allowed, err := s.registrationAdmitted(ctx)
	if err != nil {
		return err
	}
	if !allowed {
		return errmodel.ErrRegistrationDisabled
	}
	language, err := authflow.NormalizePreferredLanguage(preferredLanguage)
	if err != nil {
		return err
	}
	if _, err := s.storePendingChange(ctx, pendingChange{
		Kind:              kind,
		Target:            target,
		Username:          username,
		PasswordHash:      passwordHash,
		PreferredLanguage: language,
	}, kind.defaultTTL()); err != nil {
		return err
	}
	return s.notifyAccountExists(ctx, notifyChannel(kind), target)
}

// renewTakenRegistration gives a placeholder a fresh lifetime wherever a
// re-send renews a real pending sign-up, so its expiry matches one. It does
// nothing when no pending record holds the target.
func (s *Engine) renewTakenRegistration(ctx context.Context, kind pendingChangeKind, target string) error {
	rec, ok, err := s.pendingChangeByTarget(ctx, kind, target)
	if err != nil || !ok {
		return err
	}
	_, err = s.renewPendingChange(ctx, rec)
	return err
}

func notifyChannel(kind pendingChangeKind) string {
	if kind.isEmail() {
		return "email"
	}
	return "sms"
}

// registrationErr keeps the typed conflicts, validation codes, delivery
// sentinels and ErrRegistrationDisabled visible through the stage tag.
func registrationErr(stage string, err error) error {
	switch {
	case errors.Is(err, iam.ErrEmailInUse), errors.Is(err, iam.ErrPhoneInUse), errors.Is(err, iam.ErrUsernameInUse),
		errors.Is(err, errmodel.ErrRegistrationDisabled), authflow.ValidationErrorCode(err) != "":
		return err
	default:
		return stageErr(stage, err)
	}
}

func (s *Engine) registeredSession(ctx context.Context, in authflow.RegisterInput, out authflow.RegisterOutcome, account registeredAccount) (authflow.RegisterOutcome, error) {
	login, err := s.finishFirstFactor(ctx, loginProof{Version: account.Version, AuthenticatedAt: time.Now().UTC(), Created: true, Input: loginSessionInput{UserID: account.ID, AuthMethods: []string{"pwd"}, Event: "registration", UserAgent: in.UserAgent, IP: in.IP}})
	if err != nil {
		return authflow.RegisterOutcome{}, err
	}
	out.Kind, out.Login = authflow.RegisterSignedIn, &login
	return out, nil
}

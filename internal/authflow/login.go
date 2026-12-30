package authflow

import (
	"time"

	"github.com/open-rails/authkit/iam"
)

// IssuedSession is a freshly established refresh session plus its paired
// access token.
type IssuedSession struct {
	SessionID       string
	RefreshToken    string
	AccessToken     string
	AccessExpiresAt time.Time
}

// TokenSet is the wire shape of an IssuedSession.
func (s IssuedSession) TokenSet() iam.TokenSet {
	return NewTokenSet(s.AccessToken, s.RefreshToken, s.AccessExpiresAt)
}

// NewTokenSet builds a Bearer TokenSet whose expires_in is derived from exp;
// an empty refresh token is none.
func NewTokenSet(access, refresh string, exp time.Time) iam.TokenSet {
	t := iam.TokenSet{AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(time.Until(exp).Seconds())}
	if refresh != "" {
		t.RefreshToken = &refresh
	}
	return t
}

// LoginOutcomeKind is the closed set of ways a login attempt ends.
type LoginOutcomeKind string

const (
	LoginProviderLinked LoginOutcomeKind = "provider_linked"
	LoginContactChanged LoginOutcomeKind = "contact_changed"
	// LoginSessionIssued: the caller is signed in; Session carries the tokens.
	LoginSessionIssued LoginOutcomeKind = "session_issued"
	// LoginVerificationRequired: the identifier still needs verifying; a fresh
	// code was just sent to Verification.Identifier over Verification.Channel.
	LoginVerificationRequired LoginOutcomeKind = "verification_required"
	// LoginTwoFactorRequired: the password verified; a second factor is now
	// pending (Challenge carries the issued challenge and the factor menu).
	LoginTwoFactorRequired LoginOutcomeKind = "2fa_required"
	// LoginTwoFAEnrollmentRequired: the password verified but the deployment
	// requires a second factor the user has not enrolled yet.
	LoginTwoFAEnrollmentRequired LoginOutcomeKind = "2fa_enrollment_required"
	// LoginReauthenticationRequired: an old session must prove a first factor
	// again before it can enroll a newly required second factor.
	LoginReauthenticationRequired LoginOutcomeKind = "reauthentication_required"
	// LoginDeviceVerificationRequired: a new device past the account's limit;
	// Device carries the code's challenge.
	LoginDeviceVerificationRequired LoginOutcomeKind = "device_verification_required"
	// LoginRejected: no session; Reason says why (ErrInvalidCredentials,
	// ErrUserBanned, ErrPasswordResetRequired).
	LoginRejected         LoginOutcomeKind = "rejected"
	LoginRecoveryRequired LoginOutcomeKind = "account_recovery_required"
	// LoginRestored: the account is back and this answer signed nobody in. A
	// device-key enrollment finishes itself; any other client signs in again.
	LoginRestored LoginOutcomeKind = "account_restored"
)

// VerificationRequired names the contact channel a login is parked on and
// the challenge its code was sent for. PasswordProof, when the login proved
// the account's password, is the single-use token that lets the confirmation
// keep it (VerificationInput).
type VerificationRequired struct {
	Identifier    string
	Channel       string // "email" | "phone"
	Challenge     string
	PasswordProof string
}

// TwoFactorChallenge is the second-factor step a password login opened.
type TwoFactorChallenge struct {
	Method      string
	Destination string // where the code went (email/phone), unmasked
	Challenge   string
	Factor      MFAFactor
	Factors     []MFAFactor
}

// AccountRecoveryConfirmation is an opaque proof, never an access token or
// session. Only POST /account/recovery/confirm takes it: confirmation restores
// this deletion generation and continues the sign-in that earned it.
type AccountRecoveryConfirmation struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	PurgeAt   time.Time `json:"purge_at"`
}

// DeviceChallenge is a sign-in from a new device past
// the new-device limit (ten a day): a code went to the account's proven
// Channel ("email" or "sms") at Destination, unmasked. Channels are the
// proven channels a resend may choose.
type DeviceChallenge struct {
	Challenge   string
	Channel     string
	Destination string
	Channels    []string
}

// DeviceVerificationInput confirms a new device with its code.
type DeviceVerificationInput struct {
	UserID    string
	Challenge string
	Code      string
	UserAgent string
	IP        string
}

// LoginOutcome is the result of a password login. Exactly one of Session,
// Verification and Challenge is set, per Kind; Reason is set for LoginRejected.
type LoginOutcome struct {
	// TenantID is recovered from the proven account/flow, never a request selector.
	TenantID       iam.TenantID
	Recovery       *AccountRecoveryConfirmation
	Enrollment     *iam.TokenSet
	AllowedMethods []iam.TwoFactorMethod
	ReturnTo       string
	Created        bool
	Kind           LoginOutcomeKind
	UserID         string
	Reason         error
	// CountIPFailure is true when a rejected password login did not prove the
	// account's password (e.g. invalid_credentials, or a wrong-password attempt
	// against a forced-reset account) and must count toward per-IP failure
	// rate limiting / adaptive CAPTCHA.
	CountIPFailure bool
	Session        *IssuedSession
	Verification   *VerificationRequired
	Challenge      *TwoFactorChallenge
	Device         *DeviceChallenge
}

// PasswordLoginInput is a password login attempt. Identifier is an email
// (contains "@"), an E.164 phone ("+…") or a username.
type PasswordLoginInput struct {
	Identifier string
	Password   string
	UserAgent  string
	IP         string
}

// RegisterInput is a native-user registration attempt: Identifier is an email
// or an E.164 phone; the account is password-backed.
type RegisterInput struct {
	Identifier         string
	Username           string
	Password           string
	PreferredLanguage  string
	AccountInviteToken string
	// Agreements are the documents the sign-up accepts (Config.Agreements).
	Agreements []iam.AgreementRef
	UserAgent  string
	IP         string
}

// RegisterOutcomeKind is the closed set of ways a registration ends.
type RegisterOutcomeKind string

const (
	// RegisterSignedIn: the account exists; Login is its first sign-in (a
	// session, or the step it waits on).
	RegisterSignedIn RegisterOutcomeKind = "signed_in"
	// RegisterVerifyEmail / RegisterVerifyPhone: the registration is pending
	// until the code sent to the identifier for Challenge is confirmed.
	RegisterVerifyEmail RegisterOutcomeKind = "verify_email"
	RegisterVerifyPhone RegisterOutcomeKind = "verify_phone"
)

// RegisterOutcome reports who was registered and what happens next.
type RegisterOutcome struct {
	Login     *LoginOutcome
	Kind      RegisterOutcomeKind
	Challenge string
	Username  string
	Email     *string
	Phone     *string
}

// PendingRegistration represents an unverified registration
type PendingRegistration struct {
	Email             string
	Username          string
	PasswordHash      string
	PreferredLanguage string
}

// InviteRedemption is the group and role a redeemed invite link granted.
type InviteRedemption struct {
	GroupID string
	Persona iam.Persona
	Role    iam.Role
}

type PasswordlessStartRequest struct {
	Identifier         string
	Mode               string
	ReturnTo           string
	PreferredLanguage  string
	AccountInviteToken string
}

// PasswordlessStartResult: Challenge is the start's handle, whether or not a
// code went out (Sent).
type PasswordlessStartResult struct {
	Challenge string
	Sent      bool
	Channel   string
	Code      string
	LinkURL   string
}

// PasswordlessLoginInput selects either a typed code, with the challenge its
// start answered, or a link token, never both, and supplies request metadata
// for the resulting authentication. Identifier, when set, must be the
// address the code or link went to.
type PasswordlessLoginInput struct {
	Identifier string
	Challenge  string
	Code       string
	Token      string
	// Agreements are the documents a sign-up accepts (Config.Agreements).
	Agreements []iam.AgreementRef
	UserAgent  string
	IP         string
}

// VerificationInput completes a delivered code, with the challenge its start
// answered, or a link. Identifier, when set, must be the address it went to.
// UserID and SessionID are supplied only from an authenticated host identity
// for contact changes. PasswordProof is a parked login's
// VerificationRequired.PasswordProof.
type VerificationInput struct {
	Identifier    string
	Challenge     string
	Code          string
	Token         string
	PasswordProof string
	UserID        string
	SessionID     string
	UserAgent     string
	IP            string
}

// ExternalIdentity is a provider-verified identity.
type ExternalIdentity struct {
	Provider          string // provider slug (the configured name)
	Issuer            string
	Subject           string
	Email             string
	EmailVerified     bool
	PreferredUsername string
	DisplayName       string
}

// ExternalLoginInput is an external-identity login or link attempt.
type ExternalLoginInput struct {
	Identity ExternalIdentity
	// Link authorizes a provider mutation only; it never creates a session.
	Link               *ExternalLinkAuthorization
	AccountInviteToken string
	// Agreements are the documents a sign-up through the provider accepts,
	// chosen where the browser flow began.
	Agreements []iam.AgreementRef
	// ReturnTo is where the browser flow began; the sign-in's continuations
	// carry it to their AuthResult.
	ReturnTo  string
	Event     string // session-created audit event, e.g. "oidc_login"
	UserAgent string
	IP        string
}

// ExternalLinkAuthorization records the fresh session that initiated linking.
// It is carried only in server-side browser state, never accepted from a callback.
type ExternalLinkAuthorization struct {
	UserID          string
	SessionID       string
	AuthenticatedAt time.Time
}

// DeviceKeySecondFactorRequired is returned by FinishDeviceKeyEnrollment when
// the email code and key proof are valid but the account has a usable second
// factor that was not presented (#293). Method is a factor independent of the
// enrollment mailbox (totp, sms) or backup_code. The ceremony stays live for a
// retry carrying the code; for an SMS factor the code has just been sent.
type DeviceKeySecondFactorRequired struct{ Method string }

func (e *DeviceKeySecondFactorRequired) Error() string {
	return "device key enrollment requires a second factor"
}

// DeviceKeyRecoveryRequired stops an enrollment on a self-deleted account,
// with no key enrolled. Once confirmed, the same finish succeeds.
type DeviceKeyRecoveryRequired struct{ Confirmation AccountRecoveryConfirmation }

func (e *DeviceKeyRecoveryRequired) Error() string {
	return "device key enrollment requires account recovery"
}

// DeviceKey is the public projection of one native-client credential.
type DeviceKeyChallenge struct {
	ID        string
	Challenge string
	ExpiresAt time.Time
}

// DeviceKeyAuthResult is a device key's sign-in: its account, access token
// and key.
type DeviceKeyAuthResult struct {
	UserID      string
	AccessToken string
	ExpiresAt   time.Time
	DeviceKey   iam.DeviceKey
}

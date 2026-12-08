package authflow

import (
	"slices"
	"sort"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/contact"
)

type MFAStatus struct {
	Enabled        bool
	Satisfied      bool
	AllowedMethods []iam.TwoFactorMethod
}

type TwoFactorSettings struct {
	UserID       string
	Enabled      bool
	Method       string // "email", "sms", or "totp"
	PhoneNumber  *string
	TOTPSecret   []byte
	LastTOTPStep *int64
	BackupCodes  []string // Hashed backup codes
	Factors      []MFAFactor
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// MFAFactor is a stored second factor; TwoFactorFactor is how the wire shows
// it.
type MFAFactor struct {
	ID          string
	UserID      string
	Method      string
	PhoneNumber *string
	// Email is the address an email factor was proven for; its codes go
	// there, never to the account's current address.
	Email        *string
	TOTPSecret   []byte
	LastTOTPStep *int64
	IsDefault    bool
	Enabled      bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// FactorEnrollmentMode distinguishes restricted enrollment grants from authenticated factor management.
type FactorEnrollmentMode string

const (
	// FirstFactorOnly permits a restricted grant to enroll only when no factor exists.
	FirstFactorOnly FactorEnrollmentMode = "first_factor_only"
	// AllowAdditionalFactors permits fresh authenticated users to add a new method.
	AllowAdditionalFactors FactorEnrollmentMode = "allow_additional_factors"
)

// TwoFactorEnrollmentScope is what an enrollment call may do: the factor
// slot policy and whether the account already holds a factor.
type TwoFactorEnrollmentScope struct {
	Mode       FactorEnrollmentMode
	HasFactors bool
}

// TwoFactorEnrollInput is one enrollment request: a setup to start (no Code),
// or the factor its Code proves to add.
type TwoFactorEnrollInput struct {
	LoginChallenge string
	// SessionID is the caller's session; a confirmed code marks it 2FA-verified.
	SessionID   string
	UserAgent   string
	IP          string
	UserID      string
	Mode        FactorEnrollmentMode
	Method      string // "email" | "sms" | "totp"
	Code        string // email/SMS setup code or TOTP code; empty starts the method's setup
	PhoneNumber string
	MakeDefault bool
}

// TwoFactorEnrollKind is the closed set of enrollment results.
type TwoFactorEnrollKind string

const (
	TwoFactorEnrollCodeSent    TwoFactorEnrollKind = "code_sent"    // email/SMS setup code delivered
	TwoFactorEnrollTOTPStarted TwoFactorEnrollKind = "totp_started" // secret + otpauth URI handed out
	TwoFactorEnrollEnabled     TwoFactorEnrollKind = "enabled"
)

// TwoFactorEnrollOutcome carries the setup code's Destination for
// TwoFactorEnrollCodeSent, the TOTP material for TwoFactorEnrollTOTPStarted,
// and for TwoFactorEnrollEnabled the new Factor with the plaintext backup
// codes (shown once, the first factor's only). SessionVerified reports that
// the input session now holds 2FA assurance.
type TwoFactorEnrollOutcome struct {
	Login           *LoginOutcome
	Kind            TwoFactorEnrollKind
	Method          string
	Destination     string
	Secret          string
	OTPAuthURI      string
	Factor          MFAFactor
	BackupCodes     []string
	SessionVerified bool
}

// LoginChallengeInput supplies the second proof; clients never supply AMR or
// first-factor provenance. Backup codes are independently stored recovery keys.
type LoginChallengeInput struct {
	UserID     string
	Challenge  string
	FactorID   string
	Code       string
	BackupCode bool
	UserAgent  string
	IP         string
}

// MFAContinuationRequiredError identifies the already-validated refresh session
// that needs a first-factor continuation. It never authorizes an arbitrary user.
type MFAContinuationRequiredError struct {
	UserID    string
	SessionID string
	Reason    error
}

func (e *MFAContinuationRequiredError) Error() string { return e.Reason.Error() }

func (e *MFAContinuationRequiredError) Unwrap() error { return e.Reason }

// ProfileInput is what the transport knows that the engine does not: the
// verified claims' username, auth time and sensitivity.
type ProfileInput struct {
	UserID          string
	ClaimsUsername  string // fallback when the row carries no username
	AuthTime        time.Time
	StepUpSatisfied bool     // the presented token is fresh enough for sensitive actions
	AuthMethods     []string // the presented token's authentication methods (amr)
}

// StepUpCredentials is what an account can re-authenticate with.
type StepUpCredentials struct {
	Password     bool
	SecondFactor bool // an enabled second factor
	Passkey      bool
	Email, SMS   bool // a proven address a code can reach now
	Solana       bool // a linked wallet
	// Providers are the linked providers that prove a fresh sign-in.
	Providers []string
}

// Methods lists the step-up methods that clear the sensitive-action gate. An
// account with a second factor steps up with it or a passkey, which is
// multi-factor itself; any other steps up with each way it signs in.
func (c StepUpCredentials) Methods() []string {
	methods := []string{}
	add := func(ok bool, method string) {
		if ok && !slices.Contains(methods, method) {
			methods = append(methods, method)
		}
	}
	if c.SecondFactor {
		add(true, "2fa")
		add(c.Passkey, "passkey")
		return methods
	}
	add(c.Password, "password")
	add(c.Passkey, "passkey")
	add(c.Email, "email")
	add(c.SMS, "sms")
	add(c.Solana, "solana")
	providers := slices.Clone(c.Providers)
	sort.Strings(providers)
	for _, provider := range providers {
		add(true, provider)
	}
	return methods
}

// StepUpFactors lists the second factors a step-up can use: none unless 2FA
// is enabled.
func StepUpFactors(settings *TwoFactorSettings) []TwoFactorFactor {
	if settings == nil || !settings.Enabled {
		return []TwoFactorFactor{}
	}
	return WireFactors(settings.Factors)
}

// NewTwoFactorStatus is the account's second-factor state; nil settings is
// an account that never enrolled.
func NewTwoFactorStatus(settings *TwoFactorSettings, allowed []iam.TwoFactorMethod) TwoFactorStatus {
	if allowed == nil {
		allowed = []iam.TwoFactorMethod{}
	}
	if settings == nil {
		return TwoFactorStatus{Factors: []TwoFactorFactor{}, AllowedMethods: allowed}
	}
	return TwoFactorStatus{
		Enabled:              settings.Enabled,
		Factors:              WireFactors(settings.Factors),
		AllowedMethods:       allowed,
		BackupCodesRemaining: len(settings.BackupCodes),
	}
}

// WireFactor is f as the wire shows it, its code destination masked.
func WireFactor(f MFAFactor) TwoFactorFactor {
	out := TwoFactorFactor{ID: f.ID, Method: f.Method, IsDefault: f.IsDefault}
	destination := f.Email
	if f.Method == "sms" {
		destination = f.PhoneNumber
	}
	if destination != nil && f.Method != "totp" {
		masked := contact.MaskDestination(*destination)
		out.Destination = &masked
	}
	return out
}

// WireFactors is WireFactor over factors, never nil.
func WireFactors(factors []MFAFactor) []TwoFactorFactor {
	out := make([]TwoFactorFactor, 0, len(factors))
	for _, f := range factors {
		out = append(out, WireFactor(f))
	}
	return out
}

package httpapi

import (
	"encoding/json"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
)

// The HTTP-only wire shapes: request bodies, query strings and the responses
// that have no iam type. Domain results are the iam types themselves. The
// route catalog names each route's shapes, and internal/cmd/contract
// generates openapi.json and the TypeScript wire types from them.
//
// Conventions (catalog_test.go enforces them): every response field is always
// present; an unset value is null (a pointer), a list is [] and a map {}; no
// omitempty; times are time.Time, written in UTC.

// PageQuery is ?cursor= and ?limit= of every paged list. The cursor is opaque;
// limit is 1-500 (default 50).
type PageQuery struct {
	Cursor string `query:"cursor"`
	Limit  *int   `query:"limit"`
}

// EventQuery reads one retained log; after is opaque and type repeats.
// authority=true selects only authority-wide events and requires root access.
type EventQuery struct {
	After     string   `query:"after"`
	Limit     *int     `query:"limit"`
	Types     []string `query:"type"`
	Authority bool     `query:"authority"`
}

// Requests.

type TokenRefreshRequest struct {
	GrantType string `json:"grant_type"`
	// RefreshToken is empty on cookie mounts, where the cookie carries it.
	RefreshToken string `json:"refresh_token"`
}

type PasswordLoginRequest struct {
	Identifier string `json:"identifier"` // email, phone number or username
	Password   string `json:"password"`
	// CaptchaToken is required after repeated failed password logins from the
	// same IP address when capabilities name a captcha.
	CaptchaToken string `json:"captcha_token,omitempty"`
}

type TokenRequest struct {
	Token string `json:"token"`
}

type PasswordlessStartRequest struct {
	Identifier        string `json:"identifier"`
	Mode              string `json:"mode"`
	ReturnTo          string `json:"return_to"`
	PreferredLanguage string `json:"preferred_language"`
	InviteCode        string `json:"invite_code"`
	// CaptchaToken is the bot challenge's answer, required when
	// capabilities name a captcha.
	CaptchaToken string `json:"captcha_token"`
}

// CodeChallenge answers a start that may send a code: the challenge a code
// is confirmed with. It looks the same whether or not a code went out.
type CodeChallenge struct {
	Challenge string `json:"challenge"`
}

// CodeOrLinkRequest is {challenge, code} or {token}. Identifier, when given,
// must be the address the code or link went to.
type CodeOrLinkRequest struct {
	Identifier string `json:"identifier"`
	Challenge  string `json:"challenge"`
	Code       string `json:"code"`
	Token      string `json:"token"`
	// Agreements are the documents a sign-up accepts: a code for a new
	// contact answers agreement_required until they cover
	// Registration.Agreements, and stays valid for that retry.
	Agreements []iam.AgreementRef `json:"agreements"`
}

// VerifyConfirmRequest is POST /verify/confirm: {challenge, code} or {token},
// with the sign-in's verification.password_proof when a password sign-in sent
// the code. Identifier, when given, must be the address it went to.
type VerifyConfirmRequest struct {
	Identifier    string `json:"identifier"`
	Challenge     string `json:"challenge"`
	Code          string `json:"code"`
	Token         string `json:"token"`
	PasswordProof string `json:"password_proof"`
}

type DeviceKeyEnrollBeginRequest struct {
	Email     string `json:"email"`
	PublicKey string `json:"public_key"`
	Label     string `json:"label"`
}

type DeviceKeyEnrollFinishRequest struct {
	EnrollmentID string `json:"enrollment_id"`
	Code         string `json:"code"`
	Signature    string `json:"signature"`
	SecondFactor string `json:"code_2fa"`
}

type DeviceKeyLoginBeginRequest struct {
	DeviceKeyID string `json:"device_key_id"`
}

type DeviceKeyLoginFinishRequest struct {
	ChallengeID string `json:"challenge_id"`
	Signature   string `json:"signature"`
}

type IdentifierRequest struct {
	Identifier string `json:"identifier"`
}

type IdentifierPasswordRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

type PasswordResetConfirmRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type RegisterRequest struct {
	Identifier string `json:"identifier"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	InviteCode string `json:"invite_code"`
	// Agreements are the documents the sign-up accepts (Config.Agreements).
	Agreements []iam.AgreementRef `json:"agreements"`
	// CaptchaToken is the bot challenge's answer, required when
	// capabilities name a captcha.
	CaptchaToken string `json:"captcha_token"`
}

// AgreementsRequest accepts documents at their current versions.
type AgreementsRequest struct {
	Agreements []iam.AgreementRef `json:"agreements"`
}

// UserAgreements is GET /me/agreements: every version the caller accepted,
// and the documents due now (agreements_due).
type UserAgreements struct {
	Accepted []iam.AgreementAcceptance `json:"accepted"`
	Due      []iam.Agreement           `json:"due"`
}

type AvailabilityQuery struct {
	Username    string `query:"username"`
	Email       string `query:"email"`
	PhoneNumber string `query:"phone_number"`
}

type PasswordChangeRequest struct {
	NewPassword string `json:"new_password"`
}

// PasswordRequest carries a password that re-authenticates the session.
type PasswordRequest struct {
	Password string `json:"password"`
}

type LabelRequest struct {
	Label string `json:"label"`
}

// TwoFactorStepUpRequest is a code from the factor factor_id (the default
// when empty), or a backup code.
type TwoFactorStepUpRequest struct {
	Code       string `json:"code"`
	FactorID   string `json:"factor_id"`
	BackupCode bool   `json:"backup_code"`
}

// TwoFactorSendRequest names the second factor a step-up code goes to (the
// default when empty).
type TwoFactorSendRequest struct {
	FactorID string `json:"factor_id"`
}

// StepUpCodeSendRequest names the proven address a step-up code goes to:
// "email" or "sms".
type StepUpCodeSendRequest struct {
	Channel string `json:"channel"`
}

type CodeRequest struct {
	Code string `json:"code"`
}

// ProfileUpdateRequest is PATCH /me: an absent field is unchanged. Public
// metadata is the host's to write, never the user's.
type ProfileUpdateRequest struct {
	Username          *string `json:"username"`
	PreferredLanguage *string `json:"preferred_language"`
}

type EmailChangeRequest struct {
	Email string `json:"email"`
}

type PhoneChangeRequest struct {
	PhoneNumber string `json:"phone_number"`
}

// TwoFactorSetupRequest starts a factor's setup: a code to the email or phone,
// or an authenticator app's secret.
type TwoFactorSetupRequest struct {
	Method      string  `json:"method"`
	PhoneNumber *string `json:"phone_number"`
}

// TwoFactorFactorCreateRequest adds the factor whose setup code it carries.
type TwoFactorFactorCreateRequest struct {
	Method      string  `json:"method"`
	Code        string  `json:"code"`
	PhoneNumber *string `json:"phone_number"`
	Default     bool    `json:"default"`
}

type TwoFactorFactorUpdateRequest struct {
	Default bool `json:"default"`
}

// SessionEventQuery pages a session history, newest first; kind repeats.
type SessionEventQuery struct {
	PageQuery
	Kind []string `query:"kind"`
}

// UsersQuery looks public users up by id (comma-separated, at most 100) or
// by username (former names resolve too).
type UsersQuery struct {
	IDs      string `query:"ids"`
	Username string `query:"username"`
}

type ReturnToRequest struct {
	ReturnTo string `json:"return_to"`
}

type TwoFactorVerifyRequest struct {
	UserID     string `json:"user_id"`
	Code       string `json:"code"`
	Challenge  string `json:"challenge"`
	FactorID   string `json:"factor_id"`
	BackupCode bool   `json:"backup_code"`
}

// DeviceVerificationSendRequest resends a new device's code; an empty
// channel keeps the first available.
type DeviceVerificationSendRequest struct {
	UserID    string `json:"user_id"`
	Challenge string `json:"challenge"`
	Channel   string `json:"channel"`
}

type DeviceVerificationConfirmRequest struct {
	UserID    string `json:"user_id"`
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

type TwoFactorChallengeRequest struct {
	UserID    string `json:"user_id"`
	Challenge string `json:"challenge"`
	FactorID  string `json:"factor_id"`
}

type SolanaChallengeRequest struct {
	Address  string `json:"address"`
	Username string `json:"username"`
}

// SolanaSignInRequest is the wallet-standard sign-in output: the one
// camelCase body on the wire.
type SolanaSignInRequest struct {
	Output SolanaSignInOutput `json:"output"`
}

type SolanaSignInOutput struct {
	Account       SolanaAccount `json:"account"`
	Signature     string        `json:"signature"`
	SignedMessage string        `json:"signedMessage"`
}

type SolanaAccount struct {
	Address   string `json:"address"`
	PublicKey string `json:"publicKey"`
}

// UserListQuery is the admin user directory's query. total=true counts every
// match into the page's total, at the price of a count.
type UserListQuery struct {
	PageQuery
	Search      string `query:"search"`
	RootRole    string `query:"root_role"`
	TenantRole  string `query:"tenant_role"`
	Status      string `query:"status"`
	Sort        string `query:"sort"`
	Order       string `query:"order"`
	Entitlement string `query:"entitlement"`
	Total       bool   `query:"total"`
}

// UserMetricsQuery is GET /admin/metrics/users: the first and last UTC
// dates, YYYY-MM-DD; to defaults to today and from to 29 days before it.
type UserMetricsQuery struct {
	From string `query:"from"`
	To   string `query:"to"`
}

// NameReservationListQuery is GET /admin/usernames/reservations: one name
// (compared by key) and holds (hold repeats; none is every hold).
type NameReservationListQuery struct {
	PageQuery
	Name  string   `query:"name"`
	Holds []string `query:"hold"`
}

// NameReleaseRequest is POST /admin/usernames/reservations/release: the
// reservations of a name, of holds, or both, and why.
type NameReleaseRequest struct {
	Name   string         `json:"name"`
	Holds  []iam.NameHold `json:"holds"`
	Reason string         `json:"reason"`
	DryRun bool           `json:"dry_run"`
}

// BanRequest is the ban to put in force; a null until bans indefinitely.
type BanRequest struct {
	Reason *string    `json:"reason"`
	Until  *time.Time `json:"until"`
}

// TenantCreateRequest is POST /admin/tenants: the tenant's stable UUID, chosen
// by the provisioning caller so a retry repeats the same request, and its name.
type TenantCreateRequest struct {
	ID   iam.TenantID `json:"id"`
	Slug string       `json:"slug"`
}

// TenantRenameRequest is PATCH /admin/tenants/{tenant_id}: the tenant's new
// name.
type TenantRenameRequest struct {
	Slug string `json:"slug"`
}

// AdminUserUpdateRequest is PATCH /admin/users/{user_id}: an absent field is
// unchanged.
type AdminUserUpdateRequest struct {
	Email                 *string `json:"email"`
	PhoneNumber           *string `json:"phone_number"`
	Username              *string `json:"username"`
	PreferredLanguage     *string `json:"preferred_language"`
	MFARequired           *bool   `json:"mfa_required"`
	PasswordResetRequired *bool   `json:"password_reset_required"`
}

// MemberListQuery filters a group's members; kind and role repeat, user_id
// selects one user member, and expand=user adds each user member's PublicUser.
type MemberListQuery struct {
	PageQuery
	Kind   []string `query:"kind"`
	Role   []string `query:"role"`
	UserID string   `query:"user_id"`
	Expand []string `query:"expand"`
}

// MemberRoleRequest is the role a member holds in the group.
type MemberRoleRequest struct {
	Role string `json:"role"`
}

// GroupRoleCreateRequest defines a custom role: name makes it
// `<persona>:custom-<name>`.
type GroupRoleCreateRequest struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

// GroupRoleUpdateRequest replaces what a custom role grants.
type GroupRoleUpdateRequest struct {
	Permissions []string `json:"permissions"`
}

type APIKeyCreateRequest struct {
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at"`
	// ProvisionsFor is a remote application of the group: the key may push
	// its users to the group's directory over SCIM.
	ProvisionsFor *string `json:"provisions_for"`
}

// InvitationCreateRequest makes an invite link (no email), or emails an
// invitation. A root invitation with an email and no role invites someone to
// register.
type InvitationCreateRequest struct {
	Role      string     `json:"role"`
	Email     string     `json:"email"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type InvitationRedeemRequest struct {
	Code string `json:"code"`
}

// SetupRequest spends a setup link's token on the owner account.
type SetupRequest struct {
	Token    string `json:"token"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type GroupQuery struct {
	GroupID string `query:"group_id"`
}

// PermissionsQuery optionally excludes inherited authority for app UIs.
type PermissionsQuery struct {
	GroupID string `query:"group_id"`
	Direct  bool   `query:"direct"`
}

// PermissionsBatchQuery asks for the caller's role and permissions in up to 20
// groups at once (?group_id=root&group_id=<uuid>); direct excludes inherited
// authority.
type PermissionsBatchQuery struct {
	GroupID []string `query:"group_id"`
	Direct  bool     `query:"direct"`
}

type OIDCLoginStartRequest struct {
	ReturnTo   string `json:"return_to"`
	InviteCode string `json:"invite_code"`
	UI         string `json:"ui"`
	PopupNonce string `json:"popup_nonce"`
	// Agreements are the documents a sign-up through the provider accepts.
	Agreements []iam.AgreementRef `json:"agreements"`
}

// OIDCExchangeRequest trades a browser OIDC result's one-time code.
type OIDCExchangeRequest struct {
	Code string `json:"code"`
}

type OIDCLoginQuery struct {
	UI         string `query:"ui"`
	PopupNonce string `query:"popup_nonce"`
	ReturnTo   string `query:"return_to"`
	// DPoPJKT binds the session to the key with this RFC 7638 thumbprint
	// (RFC 9449 §10).
	DPoPJKT string `query:"dpop_jkt"`
}

type OIDCCallbackQuery struct {
	State  string `query:"state"`
	Code   string `query:"code"`
	Error  string `query:"error"`
	Format string `query:"format"`
}

// WebAuthnCredential is a browser's WebAuthn credential response, passed
// through as the browser produced it.
type WebAuthnCredential = json.RawMessage

// Responses.

// Capabilities is the public, static feature discovery.
type Capabilities struct {
	Registration           RegistrationCapabilities `json:"registration"`
	ExternalLoginProviders []ExternalLoginProvider  `json:"external_login_providers"`
	Username               UsernameCapabilities     `json:"username"`
	Password               PasswordCapabilities     `json:"password"`
	Passwordless           PasswordlessCapabilities `json:"passwordless"`
	Passkeys               PasskeyCapabilities      `json:"passkeys"`
	Solana                 SolanaCapabilities       `json:"solana"`
	Verification           VerificationCapabilities `json:"verification"`
	Channels               ChannelCapabilities      `json:"channels"`
	TwoFactor              TwoFactorCapabilities    `json:"two_factor"`
	Invitations            InvitationCapabilities   `json:"invitations"`
	Languages              []string                 `json:"languages"`
	// Agreements are the documents users accept, at their current versions.
	Agreements []iam.Agreement `json:"agreements"`
	SMS        SMSCapabilities `json:"sms"`
	// Captcha is the bot challenge /passwordless/start and /register
	// require (Deps.Captcha); null when none.
	Captcha *iam.CaptchaWidget `json:"captcha"`
	// LoginCaptcha is the adaptive bot challenge /password/login requires only
	// after repeated failures from an IP (Deps.LoginCaptcha, or Deps.Captcha);
	// null when none.
	LoginCaptcha *iam.CaptchaWidget `json:"login_captcha,omitempty"`
	// DPoP is "required": every sign-in proves a DPoP key (RFC 9449).
	DPoP  string     `json:"dpop"`
	Paths MountPaths `json:"paths"`
	// RouteGroups are the route groups this deployment serves, each with at
	// least one route mounted: a console shows what they serve (groups:
	// members and roles; invitations; admin: accounts; setup).
	RouteGroups []iam.RouteGroup `json:"route_groups"`
}

// MountPaths are the serving mount's anchors as full paths, so a client that
// knows one AuthKit URL finds the rest; null when not mounted.
type MountPaths struct {
	API  string  `json:"api"`
	OIDC *string `json:"oidc"`
	JWKS *string `json:"jwks"`
}

type RegistrationCapabilities struct {
	Mode                string `json:"mode"`
	InviteTokenRequired bool   `json:"invite_token_required"`
	// Agreements are the keys of the documents a sign-up accepts.
	Agreements []string `json:"agreements"`
}

// InvitationCapabilities says whether invitations are on
// (Config.Invitations).
type InvitationCapabilities struct {
	Enabled bool `json:"enabled"`
}

type ExternalLoginProvider struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	SupportsLogin        bool   `json:"supports_login"`
	SupportsRegistration bool   `json:"supports_registration"`
	SupportsLink         bool   `json:"supports_link"`
}

// UsernameCapabilities is the interactive username rule. Pattern is the fixed
// character rule; length is bounded separately. Renames says whether users
// may rename themselves, and how often.
type UsernameCapabilities struct {
	MinLength             int               `json:"min_length"`
	MaxLength             int               `json:"max_length"`
	Pattern               string            `json:"pattern"`
	Renames               bool              `json:"renames"`
	RenameIntervalSeconds int64             `json:"rename_interval_seconds"`
	FormerNames           naming.PolicyInfo `json:"former_names"`
}

// ChannelCapabilities says which contact channels can deliver now: a sender
// is configured and its health verdict is not a failure.
type ChannelCapabilities struct {
	Email bool `json:"email"`
	SMS   bool `json:"sms"`
}

// SMSCapabilities is the text-message policy (Config.SMSCountries).
type SMSCapabilities struct {
	// Countries are the regions messages may go to (ISO 3166-1 alpha-2);
	// empty allows every region.
	Countries []string `json:"countries"`
}

// TwoFactorCapabilities is the 2FA policy and the second factors a user can
// enroll now (Client.TwoFactorMethods).
type TwoFactorCapabilities struct {
	Mode    iam.TwoFactorMode     `json:"mode"`
	Methods []iam.TwoFactorMethod `json:"methods"`
}

// PasswordCapabilities is everything a browser needs to pre-validate a new
// password except the blocklist itself. AllowCommon says the blocklist is off.
type PasswordCapabilities struct {
	MinLength int `json:"min_length"`
	MaxLength int `json:"max_length"`
}

type PasswordlessCapabilities struct {
	Enabled  bool     `json:"enabled"`
	Channels []string `json:"channels"`
}

type PasskeyCapabilities struct {
	Login bool `json:"login"`
}

type SolanaCapabilities struct {
	Login bool `json:"login"`
}

type VerificationCapabilities struct {
	Registration string `json:"registration"`
}

// AuthStatus is where a sign-in stands.
type AuthStatus string

const (
	// AuthComplete: signed in (or re-authenticated); token_set and user are set.
	AuthComplete AuthStatus = "complete"
	// AuthSecondFactorRequired: the first factor passed; answer second_factor
	// at POST /2fa/verify (or switch factor at POST /2fa/challenge).
	AuthSecondFactorRequired AuthStatus = "second_factor_required"
	// AuthEnrollmentRequired: the account must add a second factor first;
	// enrollment.token_set reaches only POST /me/2fa/setup and /me/2fa/factors.
	AuthEnrollmentRequired AuthStatus = "enrollment_required"
	// AuthReauthenticationRequired: a valid but old session must repeat a
	// first factor before satisfying newly required MFA.
	AuthReauthenticationRequired AuthStatus = "reauthentication_required"
	// AuthVerificationRequired: a code went to verification.identifier; confirm
	// it at POST /verify/confirm.
	AuthVerificationRequired AuthStatus = "verification_required"
	// AuthAccountRecoveryRequired: the account is deleted and restorable. No
	// session exists; POST /account/recovery/confirm with recovery.token
	// restores it and continues this sign-in.
	AuthAccountRecoveryRequired AuthStatus = "account_recovery_required"
	// AuthDeviceVerificationRequired: a new device past the account's limit
	// (ten new devices a day); a code went to the owner's
	// device_verification.channel. Confirm it at POST
	// /device-verification/confirm (or resend at /device-verification/send).
	AuthDeviceVerificationRequired AuthStatus = "device_verification_required"
)

// AuthResult is every sign-in and re-authentication answer: a session, or
// the one next step the status names. Only the members of that status are
// set; the rest are null.
type AuthResult struct {
	Status   AuthStatus    `json:"status"`
	TokenSet *iam.TokenSet `json:"token_set"`
	User     *iam.User     `json:"user"`
	// Created: this sign-in created the account.
	Created  bool    `json:"created"`
	ReturnTo *string `json:"return_to"`
	// FreshAuth: the session's step-up state after a re-authentication.
	FreshAuth *FreshAuth `json:"fresh_auth"`
	// DeviceKey: a device-key sign-in's key.
	DeviceKey        *iam.DeviceKey                        `json:"device_key"`
	SecondFactor     *SecondFactorStep                     `json:"second_factor"`
	Enrollment       *EnrollmentStep                       `json:"enrollment"`
	Reauthentication *ReauthenticationStep                 `json:"reauthentication"`
	Verification     *VerificationStep                     `json:"verification"`
	Recovery         *authflow.AccountRecoveryConfirmation `json:"recovery"`
	// DeviceVerification: a new device's code step.
	DeviceVerification *DeviceVerificationStep `json:"device_verification"`
	// AgreementsDue: on a completed sign-in, the documents the user is asked
	// to accept now (POST /me/agreements); empty otherwise.
	AgreementsDue []iam.Agreement `json:"agreements_due"`
}

// SecondFactorStep is a sign-in waiting on its second factor: the challenge
// to answer, the factor its code went to, and the factors to switch to.
type SecondFactorStep struct {
	UserID    string            `json:"user_id"`
	Challenge string            `json:"challenge"`
	Factor    TwoFactorFactor   `json:"factor"`
	Factors   []TwoFactorFactor `json:"factors"`
}

// DeviceVerificationStep is a sign-in from a new device waiting on the code
// sent to the account's proven Channel ("email" or "sms"), at Destination,
// masked. Channels are the ones a resend may choose.
type DeviceVerificationStep struct {
	UserID      string   `json:"user_id"`
	Challenge   string   `json:"challenge"`
	Channel     string   `json:"channel"`
	Destination string   `json:"destination"`
	Channels    []string `json:"channels"`
}

// EnrollmentStep is a sign-in waiting on a first second factor. TokenSet is
// a restricted enrollment token, not a session.
type EnrollmentStep struct {
	TokenSet       iam.TokenSet          `json:"token_set"`
	AllowedMethods []iam.TwoFactorMethod `json:"allowed_methods"`
}

// ReauthenticationStep preserves the account identity, but grants no access.
type ReauthenticationStep struct {
	UserID string `json:"user_id"`
	Reason string `json:"reason"`
}

// VerificationStep is a sign-in waiting on a contact proof; the code went to
// Identifier over Channel ("email" or "phone"). PasswordProof, when the
// sign-in proved the account's password, is a single-use token: send it with
// the code to POST /verify/confirm and the account keeps that password.
// Without it, an account's first proof retires a password nobody proved
// alongside it.
type VerificationStep struct {
	Identifier string `json:"identifier"`
	Channel    string `json:"channel"`
	// Challenge: confirm the code with it.
	Challenge     string  `json:"challenge"`
	PasswordProof *string `json:"password_proof"`
}

// Availability answers each field asked for; null for a field not asked.
type Availability struct {
	Username    *AvailabilityField `json:"username"`
	Email       *AvailabilityField `json:"email"`
	PhoneNumber *AvailabilityField `json:"phone_number"`
}

// AvailabilityField is one answer; Error is the wire code that makes the
// value unavailable.
type AvailabilityField struct {
	Available bool    `json:"available"`
	Error     *string `json:"error"`
}

// DeviceKeyEnrollment is an enrollment ceremony in progress: the challenge
// to sign, beside the code emailed to the address.
type DeviceKeyEnrollment struct {
	EnrollmentID string    `json:"enrollment_id"`
	Challenge    string    `json:"challenge"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// DeviceKeyLoginChallenge is the challenge a device key signs to sign in.
type DeviceKeyLoginChallenge struct {
	ChallengeID string    `json:"challenge_id"`
	Challenge   string    `json:"challenge"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// FreshAuth is the session's step-up state after a re-authentication.
type FreshAuth = authflow.FreshAuth

// OIDCStart is where to send the browser to sign in with a provider.
type OIDCStart struct {
	AuthURL string `json:"auth_url"`
	State   string `json:"state"`
}

// TwoFactorFactor is one second factor.
type TwoFactorFactor = authflow.TwoFactorFactor

// TwoFactorSetup is a factor's setup under way: where its code went, or the
// authenticator app's secret.
type TwoFactorSetup struct {
	Method      string  `json:"method"`
	Destination *string `json:"destination"`
	Secret      *string `json:"secret"`
	OTPAuthURI  *string `json:"otpauth_uri"`
}

// TwoFactorFactorCreated is a factor added. BackupCodes are the first
// factor's, shown once ([] otherwise). Auth is the sign-in an enrollment token
// finished, or the session's fresh token when the code re-verified it; null
// otherwise.
type TwoFactorFactorCreated struct {
	Factor      TwoFactorFactor `json:"factor"`
	BackupCodes []string        `json:"backup_codes"`
	Auth        *AuthResult     `json:"auth"`
}

// SignInKeyKind names a sign-in key's protocol.
type SignInKeyKind string

const (
	SignInKeyPasskey   SignInKeyKind = "passkey"
	SignInKeyDeviceKey SignInKeyKind = "device_key"
)

// SignInKey is one of the caller's passkeys or device keys. Current marks the
// device key behind the request's token.
type SignInKey struct {
	ID         string        `json:"id"`
	Kind       SignInKeyKind `json:"kind"`
	Label      *string       `json:"label"`
	CreatedAt  time.Time     `json:"created_at"`
	LastUsedAt *time.Time    `json:"last_used_at"`
	Current    bool          `json:"current"`
}

type BackupCodes struct {
	BackupCodes []string `json:"backup_codes"`
}

type SolanaChallenge struct {
	Nonce    string    `json:"nonce"`
	IssuedAt time.Time `json:"issued_at"`
	// Message is the Sign-In-With-Solana text the wallet signs.
	Message string `json:"message"`
}

// PermissionSet is the caller's role and effective permissions in one group,
// expanded over the persona's catalog: set membership, no pattern matching.
type PermissionSet struct {
	GroupID     string     `json:"group_id"`
	Persona     string     `json:"persona"`
	Role        *iam.Role  `json:"role"`
	Permissions []iam.Perm `json:"permissions"`
}

// PermissionBatch is GET /me/permissions/batch: one PermissionSet per
// requested group_id.
type PermissionBatch struct {
	Groups map[string]PermissionSet `json:"groups"`
}

// UserProfile is GET /me: the account and its sign-in and naming state.
type UserProfile = authflow.UserProfile

// UserSecurity is GET /me/security: the session's freshness and the
// account's step-up and MFA state.
type UserSecurity = authflow.UserSecurity

// The authorization server (#430). OAuthServerMetadata and the token
// endpoint's answer are OAuth protocol documents: members the protocol
// leaves out are omitted, not null.

// OAuthServerMetadata is the issuer metadata (RFC 8414, OIDC Discovery 1.0).
type OAuthServerMetadata struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint"`
	RevocationEndpoint               string   `json:"revocation_endpoint,omitempty"`
	EndSessionEndpoint               string   `json:"end_session_endpoint"`
	JWKSURI                          string   `json:"jwks_uri"`
	ScopesSupported                  []string `json:"scopes_supported"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	ResponseModesSupported           []string `json:"response_modes_supported"`
	GrantTypesSupported              []string `json:"grant_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethods         []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
	PromptValuesSupported            []string `json:"prompt_values_supported"`
	DPoPSigningAlgValuesSupported    []string `json:"dpop_signing_alg_values_supported,omitempty"`
	AuthorizationResponseIss         bool     `json:"authorization_response_iss_parameter_supported"`
	RequestParameterSupported        bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported     bool     `json:"request_uri_parameter_supported"`
	// AuthorizationDetailsTypes are the RFC 9396 types the clients may request.
	AuthorizationDetailsTypes []string `json:"authorization_details_types_supported,omitempty"`
	// TokenEndpointAuthSigningAlgs are the algorithms a private_key_jwt
	// client signs its assertion with.
	TokenEndpointAuthSigningAlgs []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	// BackchannelLogoutSupported: group clients may register a
	// backchannel_logout_uri (OIDC Back-Channel Logout 1.0).
	BackchannelLogoutSupported bool `json:"backchannel_logout_supported"`
}

// OAuthAuthorizationRequest is a pending OAuth sign-in request, as the SPA
// shows it while it signs the user in.
type OAuthAuthorizationRequest struct {
	ID         string   `json:"id"`
	ClientID   string   `json:"client_id"`
	ClientName string   `json:"client_name"`
	Scopes     []string `json:"scopes"`
	Resource   *string  `json:"resource"`
	// Prompt is the client's prompt values: "none" means the SPA must not
	// show UI (decline with login_required when nobody is signed in);
	// "login" means a fresh sign-in.
	Prompt        []string  `json:"prompt"`
	MaxAgeSeconds *int64    `json:"max_age_seconds"`
	LoginHint     *string   `json:"login_hint"`
	ExpiresAt     time.Time `json:"expires_at"`
	// Agreements are the documents the client needs the user to have
	// accepted (POST /me/agreements) before approval.
	Agreements []iam.Agreement `json:"agreements"`
	// ThirdParty is a group's client, which the user consents to: what the
	// consent screen shows. Null for this deployment's own clients.
	ThirdParty *OAuthThirdParty `json:"third_party"`
}

// OAuthThirdParty is a group client's consent screen: the group's name (as
// the host knows it), the client's links, where the browser returns, and
// each scope requested with what it allows ("" for OpenID's own).
type OAuthThirdParty struct {
	GroupName    *string                     `json:"group_name"`
	LogoURI      *string                     `json:"logo_uri"`
	ClientURI    *string                     `json:"client_uri"`
	PolicyURI    *string                     `json:"policy_uri"`
	TOSURI       *string                     `json:"tos_uri"`
	RedirectHost string                      `json:"redirect_host"`
	Scopes       []errmodel.ScopeDescription `json:"scopes"`
}

// OAuthApproveRequest approves a pending sign-in; Consent answers a group
// client's consent_required.
type OAuthApproveRequest struct {
	Consent bool `json:"consent"`
}

// OAuthAuthorizationResult is where the SPA sends the browser to finish:
// the client's redirect URI with a code or an error.
type OAuthAuthorizationResult struct {
	RedirectTo string `json:"redirect_to"`
}

// OAuthAuthorizationDeclineRequest declines a pending request: error is
// access_denied (the user refused), login_required or interaction_required
// (prompt=none could not be met).
type OAuthAuthorizationDeclineRequest struct {
	Error string `json:"error"`
}

// OAuthAuthorizeParams are the authorization request's parameters (RFC 6749
// §4.1.1, OIDC Core §3.1.2.1, RFC 7636, RFC 8707).
type OAuthAuthorizeParams struct {
	ResponseType        string   `query:"response_type"`
	ClientID            string   `query:"client_id"`
	RedirectURI         string   `query:"redirect_uri"`
	Scope               *string  `query:"scope"`
	State               *string  `query:"state"`
	Nonce               *string  `query:"nonce"`
	CodeChallenge       string   `query:"code_challenge"`
	CodeChallengeMethod string   `query:"code_challenge_method"`
	Resource            []string `query:"resource"`
	Prompt              *string  `query:"prompt"`
	MaxAge              *int     `query:"max_age"`
	LoginHint           *string  `query:"login_hint"`
	ResponseMode        *string  `query:"response_mode"`
	// DPoPJKT binds the code to a DPoP key (RFC 9449 §10).
	DPoPJKT *string `query:"dpop_jkt"`
}

// OAuthTokenParams are the token request's parameters: the authorization
// code (RFC 6749 §4.1.3), refresh (§6), client credentials (§4.4), token
// exchange (RFC 8693 §2.1) and JWT-bearer (RFC 7523 §2.1) grants. A
// confidential client authenticates with HTTP Basic or client_secret; a
// public client sends a DPoP proof, as does every jwt-bearer request.
type OAuthTokenParams struct {
	GrantType          string  `query:"grant_type"`
	Code               *string `query:"code"`
	RedirectURI        *string `query:"redirect_uri"`
	CodeVerifier       *string `query:"code_verifier"`
	RefreshToken       *string `query:"refresh_token"`
	SubjectToken       *string `query:"subject_token"`
	SubjectTokenType   *string `query:"subject_token_type"`
	RequestedTokenType *string `query:"requested_token_type"`
	// GroupID binds a token exchange's token to one group the user holds a
	// role in, or any group for a root role.
	GroupID *string `query:"group_id"`
	// Assertion is the jwt-bearer grant's JWT, signed by the key its DPoP
	// proof proves.
	Assertion    *string  `query:"assertion"`
	Scope        *string  `query:"scope"`
	ClientID     *string  `query:"client_id"`
	ClientSecret *string  `query:"client_secret"`
	Resource     []string `query:"resource"`
}

// OAuthRevokeParams are a revocation request's parameters (RFC 7009).
type OAuthRevokeParams struct {
	Token         string  `query:"token"`
	TokenTypeHint *string `query:"token_type_hint"`
	ClientID      *string `query:"client_id"`
	ClientSecret  *string `query:"client_secret"`
}

// OAuthEndSessionParams are RP-Initiated Logout's parameters.
type OAuthEndSessionParams struct {
	IDTokenHint           *string `query:"id_token_hint"`
	ClientID              *string `query:"client_id"`
	PostLogoutRedirectURI *string `query:"post_logout_redirect_uri"`
	State                 *string `query:"state"`
}

// UsernameCandidate is a currently available name, not a reservation.
type UsernameCandidate struct {
	Username string `json:"username"`
}
type UsernameQuery struct {
	Username string `query:"username"`
}

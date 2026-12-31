package authflow

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/lang"
)

// A code, link, challenge or ceremony answer that fails: ErrProofUnverifiable
// when it is wrong, unknown, spent or expired; ErrProofMismatch when it is for
// another account, purpose or channel, or the request names none.
var (
	ErrProofUnverifiable = errors.New("authkit: proof does not verify")
	ErrProofMismatch     = errors.New("authkit: proof is for another request")
)

type sessionRevokeReasonKey struct{}

// WithSessionRevokeReason annotates ctx so revoke paths can record a
// structured reason in the session log.
func WithSessionRevokeReason(ctx context.Context, reason SessionRevokeReason) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, sessionRevokeReasonKey{}, string(reason))
}

// SessionRevokeReasonFrom reads the reason WithSessionRevokeReason attached,
// or nil.
func SessionRevokeReasonFrom(ctx context.Context) *string {
	if ctx == nil {
		return nil
	}
	s, ok := ctx.Value(sessionRevokeReasonKey{}).(string)
	if !ok || s == "" {
		return nil
	}
	return &s
}

type dpopKeyCtx struct{}

// WithDPoPKey records the RFC 7638 thumbprint of the DPoP key whose proof
// accompanied a sign-in or refresh request (RFC 9449 §5), for the session it
// issues or rotates. The HTTP layer sets it after verifying the proof.
func WithDPoPKey(ctx context.Context, jkt string) context.Context {
	return context.WithValue(ctx, dpopKeyCtx{}, jkt)
}

// DPoPKey is the thumbprint WithDPoPKey recorded; "" when the request
// proved no key.
func DPoPKey(ctx context.Context) string {
	jkt, _ := ctx.Value(dpopKeyCtx{}).(string)
	return jkt
}

// SignInDevice is where a sign-in comes from, for Config.SignIn's limits.
// The HTTP layer derives it from the request; the engine sees only hashes.
type SignInDevice struct {
	// ID is "cookie:<hash>" for a browser's device cookie, else
	// "ip:<address>" (an IPv6 /64). Empty: unknown, and not limited.
	ID string `json:"id,omitempty"`
	// Issued is the device cookie this response sets ("cookie:<hash>")
	// beside an ip ID: the browser presents it next time.
	Issued string `json:"issued,omitempty"`
}

// ByAddress reports whether the device is known only by its client address.
func (d SignInDevice) ByAddress() bool { return len(d.ID) > 3 && d.ID[:3] == "ip:" }

type signInDeviceKey struct{}

type clientAddressKey struct{}

// WithClientAddress attaches the request's client address, as its rate
// limits key it (an IPv6 /64), for limits the engine applies.
func WithClientAddress(ctx context.Context, address string) context.Context {
	return context.WithValue(ctx, clientAddressKey{}, address)
}

// ClientAddressFrom is the address WithClientAddress attached, or "".
func ClientAddressFrom(ctx context.Context) string {
	a, _ := ctx.Value(clientAddressKey{}).(string)
	return a
}

type requestClientKey struct{}

// WithRequestClient attaches the app or merchant a request comes through
// (Deps.RequestClient), whose budget its text messages spend.
func WithRequestClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, requestClientKey{}, client)
}

// RequestClientFrom is the client WithRequestClient attached, or "".
func RequestClientFrom(ctx context.Context) string {
	c, _ := ctx.Value(requestClientKey{}).(string)
	return c
}

// WithSignInDevice attaches the request's device to ctx.
func WithSignInDevice(ctx context.Context, d SignInDevice) context.Context {
	return context.WithValue(ctx, signInDeviceKey{}, d)
}

// SignInDeviceFrom is the device WithSignInDevice attached, or none.
func SignInDeviceFrom(ctx context.Context) SignInDevice {
	d, _ := ctx.Value(signInDeviceKey{}).(SignInDevice)
	return d
}

// SessionRevokeReason identifies why a session (or set of sessions) was revoked.
type SessionRevokeReason string

// AuthSessionEvent is a best-effort, append-only session lifecycle record
// stored in Postgres (session_events, #245) and retained per
// the session-event retention (365 days). issuer/user_id/session_id/event are required;
// method is typically set for SessionEventCreated and reason for
// SessionEventRevoked.
type AuthSessionEvent struct {
	OccurredAt time.Time
	Issuer     string
	UserID     string
	SessionID  string
	Event      iam.SessionEventKind
	Method     *string
	Reason     *string
	IPAddr     *string
	UserAgent  *string
}

const (
	SessionRevokeReasonLogout               SessionRevokeReason = "logout"
	SessionRevokeReasonUserRevoke           SessionRevokeReason = "user_revoke"
	SessionRevokeReasonUserRevokeAll        SessionRevokeReason = "user_revoke_all"
	SessionRevokeReasonAdminRevoke          SessionRevokeReason = "admin_revoke"
	SessionRevokeReasonAdminRevokeAll       SessionRevokeReason = "admin_revoke_all"
	SessionRevokeReasonPasswordChange       SessionRevokeReason = "password_change"
	SessionRevokeReasonAdminSetPassword     SessionRevokeReason = "admin_set_password"
	SessionRevokeReasonContactChange        SessionRevokeReason = "contact_change"
	SessionRevokeReasonContactProven        SessionRevokeReason = "contact_proven"
	SessionRevokeReasonMFAReset             SessionRevokeReason = "mfa_reset"
	SessionRevokeReasonBanned               SessionRevokeReason = "banned"
	SessionRevokeReasonSoftDeleted          SessionRevokeReason = "soft_deleted"
	SessionRevokeReasonEvicted              SessionRevokeReason = "evicted"
	SessionRevokeReasonRefreshReuseDetected SessionRevokeReason = "refresh_reuse_detected"
)

const (
	SensitiveActionFreshAuthWindow = 15 * time.Minute

	// AccessTokenClockSkew is the leeway for this deployment's access token
	// and recent sign-in timestamps.
	AccessTokenClockSkew = 5 * time.Second
)

// RecentSignIn reports whether a token's assurance clears the sensitive-action
// gate: signed in within SensitiveActionFreshAuthWindow, allowing
// AccessTokenClockSkew for a future auth_time, and, for an account with a usable
// second factor (mfa), with that factor (amr otp or mfa). An account without one
// is never blocked for lacking it.
func RecentSignIn(authTime time.Time, amr []string, mfa bool, now time.Time) bool {
	if authTime.IsZero() || authTime.After(now.Add(AccessTokenClockSkew)) || now.Sub(authTime) > SensitiveActionFreshAuthWindow {
		return false
	}
	return !mfa || slices.ContainsFunc(amr, func(m string) bool {
		m = strings.ToLower(strings.TrimSpace(m))
		return m == "otp" || m == "mfa"
	})
}

type SessionFreshness struct {
	LastAuthenticatedAt           time.Time
	TimeUntilStepUpRequired       time.Duration
	StepUpRequiredForSensitiveOps bool
	AuthMethods                   []string
	// MFAAuthenticatedAt is when the session last proved a second factor.
	MFAAuthenticatedAt time.Time
	// DPoPKey is the thumbprint of the DPoP key the session is bound to; ""
	// for a bearer session.
	DPoPKey string
}

// AssuranceClaims are the token's auth_time, amr and acr. A token claims
// otp/mfa only as of the session's last MFA proof. For an account with a
// second factor (secondFactor), auth_time is that proof, so a password re-auth
// never makes it fresh, and a session that never proved it claims no MFA. For
// an account without one (passkeys only), a later re-auth without MFA is fresh
// but no longer MFA (P5).
func (f SessionFreshness) AssuranceClaims(secondFactor bool) (authTime int64, amr []string, acr string) {
	amr = NormalizeAuthMethods(f.AuthMethods)
	at := f.LastAuthenticatedAt
	switch {
	case secondFactor && !f.MFAAuthenticatedAt.IsZero():
		at = f.MFAAuthenticatedAt
	case secondFactor || !f.MFAAuthenticatedAt.IsZero() && f.MFAAuthenticatedAt.Before(f.LastAuthenticatedAt):
		amr = slices.DeleteFunc(amr, func(m string) bool { return m == "otp" || m == "mfa" })
	}
	acr = iam.AssuranceLevelPassword
	for _, method := range amr {
		if method == "otp" || method == "mfa" {
			acr = iam.AssuranceLevelMFA
			break
		}
	}
	return at.Unix(), amr, acr
}

func NormalizeAuthMethods(methods []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(methods))
	for _, method := range methods {
		method = strings.ToLower(strings.TrimSpace(method))
		if method == "" {
			continue
		}
		if _, ok := seen[method]; ok {
			continue
		}
		seen[method] = struct{}{}
		out = append(out, method)
	}
	if len(out) == 0 {
		return []string{"pwd"}
	}
	return out
}

// validationCodes are the identity-policy codes ValidationErrorCode reports:
// a 400 whose param names the offending field.
var validationCodes = map[errmodel.Code]bool{
	errmodel.CodeUsernameTooShort: true, errmodel.CodeUsernameTooLong: true, errmodel.CodeUsernameMustStartWithLetter: true,
	errmodel.CodeUsernameCannotContainAt: true, errmodel.CodeUsernameCannotStartWithPlus: true, errmodel.CodeUsernameInvalidCharacters: true,
	errmodel.CodeUsernameInUse: true, errmodel.CodeUsernameNotAllowed: true, errmodel.CodeRenameRateLimited: true,
	errmodel.CodeInvalidEmail: true, errmodel.CodeInvalidPhoneNumber: true, errmodel.CodePasswordTooShort: true, errmodel.CodePasswordTooLong: true,
	errmodel.CodePasswordTooCommon: true, errmodel.CodePasswordContainsIdentifier: true,
	errmodel.CodePasswordCompromised: true, errmodel.CodePasswordReused: true,
	errmodel.CodeInvalidPreferredLanguage: true,
}

// ValidationErrorCode returns the identity-policy code err carries, or "" when
// err is not a validation failure.
func ValidationErrorCode(err error) errmodel.Code {
	if code := errmodel.CodeOf(err); validationCodes[code] {
		return code
	}
	return ""
}

// malformedCodes refuse input for what it is, never for what is stored.
var malformedCodes = map[errmodel.Code]bool{
	errmodel.CodeUsernameTooShort: true, errmodel.CodeUsernameTooLong: true, errmodel.CodeUsernameMustStartWithLetter: true,
	errmodel.CodeUsernameCannotContainAt: true, errmodel.CodeUsernameCannotStartWithPlus: true, errmodel.CodeUsernameInvalidCharacters: true,
	errmodel.CodeInvalidIdentifier: true, errmodel.CodeInvalidEmail: true, errmodel.CodeInvalidPhoneNumber: true,
	errmodel.CodePasswordTooShort: true, errmodel.CodePasswordTooLong: true, errmodel.CodePasswordTooCommon: true,
	errmodel.CodePasswordContainsIdentifier: true,
}

// MalformedInput reports whether err refuses the input itself: the answer
// says nothing about an account, and nothing was sent.
func MalformedInput(err error) bool { return malformedCodes[errmodel.CodeOf(err)] }

// NormalizePreferredLanguage is lang.Normalize for an account's stored
// preference: "" clears it, and a value naming no language is refused.
func NormalizePreferredLanguage(language string) (string, error) {
	if strings.TrimSpace(language) == "" {
		return "", nil
	}
	if l := lang.Normalize(language); l != "" {
		return l, nil
	}
	return "", errmodel.E(errmodel.CodeInvalidPreferredLanguage)
}

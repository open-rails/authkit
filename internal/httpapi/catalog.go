package httpapi

//go:generate go run ../cmd/contract

import (
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/internal/scim"
	"github.com/open-rails/authkit/keys"
)

// Surface is where a route is anchored beneath the mount's base path.
type Surface string

const (
	SurfaceAPI  Surface = ""     // the JSON API, beneath the API path
	SurfaceOIDC Surface = "oidc" // browser OIDC navigations, beneath OIDCPath
	SurfaceBase Surface = "base" // the issuer's own paths (JWKS)
	// SurfaceOAuth is the authorization server's protocol endpoints beneath
	// the issuer's path: form requests and OAuth errors, no JSON envelope.
	SurfaceOAuth Surface = "oauth"
	// SurfaceSCIM is the SCIM 2.0 service providers beneath the issuer's
	// path: SCIM's media type and errors.
	SurfaceSCIM Surface = "scim"
)

// Feature is the configuration a route needs to be mounted.
type Feature string

const (
	Always              Feature = ""
	FeaturePasskeys     Feature = "passkeys"      // a passkey relying party (FrontendURL)
	FeatureRegistration Feature = "registration"  // registration not closed
	FeatureTwoFactor    Feature = "two_factor"    // two-factor authentication not disabled
	FeatureSolana       Feature = "solana"        // a Solana network set
	FeatureOIDC         Feature = "oidc"          // an identity provider configured
	FeatureGroups       Feature = "groups"        // a persona besides root
	FeatureAPIKeys      Feature = "api_keys"      // a persona whose groups hold API keys
	FeatureCustomRoles  Feature = "custom_roles"  // a persona whose groups define roles
	FeatureOAuthClients Feature = "oauth_clients" // a persona whose groups register OAuth clients
	// FeatureRemoteApplications: a persona whose groups control remote
	// applications, and so hold their users' directory.
	FeatureRemoteApplications Feature = "remote_applications"
	FeatureNewDevices         Feature = "new_devices" // the new-device limit on, or an SMS sender (phone-only accounts)
	// FeatureAuthorizationServer: AuthorizationServer declares clients.
	FeatureAuthorizationServer Feature = "authorization_server"
	// FeatureTokenEndpoint: an authorization server, or a resource server
	// redeeming trusted applications' assertions (Config.Resource).
	FeatureTokenEndpoint Feature = "token_endpoint"
)

// Features lists every Feature a route can be mounted under.
var Features = []Feature{FeaturePasskeys, FeatureRegistration, FeatureTwoFactor, FeatureSolana, FeatureOIDC, FeatureGroups, FeatureAPIKeys, FeatureCustomRoles, FeatureOAuthClients, FeatureRemoteApplications, FeatureNewDevices, FeatureAuthorizationServer, FeatureTokenEndpoint}

// Reply is one success outcome of a route: its status and body. Body is a
// zero value of the body's type, nil for none.
type Reply struct {
	Status int
	Body   any
}

// RouteSpec is one route of AuthKit's HTTP surface: the static catalog entry
// that mounts it, gates it and documents it. Paths are prefix-neutral, with
// ServeMux wildcards.
type RouteSpec struct {
	Method  string
	Path    string
	Surface Surface
	Group   iam.RouteGroup
	// Auth is the tier the route enforces before its handler runs.
	Auth iam.RouteAuthTier
	// Perm is the permission the route requires; `<persona>` stands for the
	// addressed group's persona. The route checks it when Auth is
	// AuthPermission; otherwise the operation does.
	Perm string
	// Bucket is the per-IP rate-limit bucket applied in front of the handler;
	// every route has one. Per-identifier and branch-specific buckets stay in
	// the handler.
	Bucket string
	// MountedWhen is the configuration the route needs.
	MountedWhen Feature
	// StepUp: the caller must have signed in recently (a step-up, MFA-fresh
	// when enrolled), checked after the session (M7).
	StepUp bool
	// MFAEnrollmentExempt marks the 2FA enroll/challenge/verify surface a
	// forced-enrollment-gated user must still reach (#243).
	MFAEnrollmentExempt bool
	// CacheControl is the Cache-Control of the route's successful answers.
	// Empty is no-store, every answer's default; only public metadata
	// names another.
	CacheControl string
	// Query, Request: the query string and the JSON body (zero values; nil
	// for none). Responses: every success outcome.
	Query   any
	Request any
	// Form documents an application/x-www-form-urlencoded body by its
	// query tags: the authorization server's protocol endpoints.
	Form      any
	Responses []Reply

	serve func(*Service) http.Handler
	// Handler is the mounted handler, set by APIRoutes and OIDCBrowserRoutes.
	Handler http.Handler
}

func handle(f func(*Service, http.ResponseWriter, *http.Request)) func(*Service) http.Handler {
	return func(s *Service) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f(s, w, r) })
	}
}

// rootGated checks root permission perm in front of f, for a route whose
// tier is not AuthPermission and whose operation takes no identity.
func rootGated(perm iam.Perm, f func(*Service, http.ResponseWriter, *http.Request)) func(*Service) http.Handler {
	return func(s *Service) http.Handler { return s.requirePermission(iam.RootGroup(), perm, handle(f)(s)) }
}

func groupEndpoint(spec groupRoute) func(*Service) http.Handler {
	return func(s *Service) http.Handler { return s.groupHandler(spec) }
}

func replyOK(body any) []Reply      { return []Reply{{http.StatusOK, body}} }
func replyCreated(body any) []Reply { return []Reply{{http.StatusCreated, body}} }

var (
	replyNoContent = []Reply{{Status: http.StatusNoContent}}
	replyAccepted  = []Reply{{Status: http.StatusAccepted}}
	// A start that may send a code answers its challenge.
	replyChallenge = []Reply{{http.StatusAccepted, CodeChallenge{}}}
)

// Catalog is AuthKit's whole HTTP surface, every route a configuration can
// mount. It needs no database: APIRoutes and OIDCBrowserRoutes select a
// Service's routes from it, and internal/cmd/contract generates openapi.json
// and the TypeScript wire types from it.
func Catalog() []RouteSpec {
	const (
		GET, POST, PUT, PATCH, DELETE, OPTIONS                       = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions
		auth, deviceKeys, registration, account, admin, groups, oidc = iam.RouteAuth, iam.RouteDeviceKeys, iam.RouteRegistration, iam.RouteAccount, iam.RouteAdmin, iam.RoutePermissionGroups, iam.RouteBrowserOIDC
		as                                                           = iam.RouteAuthorizationServer
		passwordless, personalTokens, invitations                    = iam.RoutePasswordless, iam.RoutePersonalAccessTokens, iam.RouteInvitations
		public, optional, required, session, permission              = iam.AuthPublic, iam.AuthOptional, iam.AuthRequired, iam.AuthSession, iam.AuthPermission
	)
	type (
		creation  = protocol.CredentialCreation
		assertion = protocol.CredentialAssertion
	)
	scimGroup := iam.RouteSCIM
	signedIn := replyOK(AuthResult{})
	usersRead := ident.RootUsersRead.String()
	return []RouteSpec{
		{Method: GET, Path: iam.JWKSPath, Surface: SurfaceBase, Group: auth, Auth: public, Bucket: ratelimit.RLJWKSRead, CacheControl: "public, max-age=300, must-revalidate",
			Responses: replyOK(keys.JWKS{}), serve: func(s *Service) http.Handler { return s.JWKSHandler() }},

		// Signing in. Every answer that signs in, or names the next step, is
		// an AuthResult.
		{Method: GET, Path: "/capabilities", Group: auth, Auth: public, Bucket: ratelimit.RLCapabilitiesRead, CacheControl: "public, max-age=300",
			Responses: replyOK(Capabilities{}), serve: handle((*Service).handleCapabilitiesGET)},
		{Method: POST, Path: "/token", Group: auth, Auth: public, Bucket: ratelimit.RLTokenRefresh,
			Request: TokenRefreshRequest{}, Responses: signedIn, serve: handle((*Service).handleAuthTokenPOST)},
		// Ends the caller's sign-in: its refresh session, or a device-key
		// token's key. Idempotent, so it stays AuthRequired.
		{Method: DELETE, Path: "/logout", Group: auth, Auth: required, Bucket: ratelimit.RLSessionLogout,
			Responses: replyNoContent, serve: handle((*Service).handleLogoutDELETE)},
		{Method: POST, Path: "/password/login", Group: auth, Auth: public, Bucket: ratelimit.RLPasswordLogin,
			Request: PasswordLoginRequest{}, Responses: signedIn, serve: handle((*Service).handlePasswordLoginPOST)},
		{Method: POST, Path: "/2fa/challenge", Group: auth, Auth: public, Bucket: ratelimit.RL2FAVerify, MountedWhen: FeatureTwoFactor, MFAEnrollmentExempt: true,
			Request: TwoFactorChallengeRequest{}, Responses: signedIn, serve: handle((*Service).handleUser2FAChallengePOST)},
		{Method: POST, Path: "/2fa/verify", Group: auth, Auth: public, Bucket: ratelimit.RL2FAVerify, MountedWhen: FeatureTwoFactor, MFAEnrollmentExempt: true,
			Request: TwoFactorVerifyRequest{}, Responses: signedIn, serve: handle((*Service).handleUser2FAVerifyPOST)},
		// A new device past the account's limit proves it with a code sent to
		// the owner: a step-up by code before the session exists.
		{Method: POST, Path: "/device-verification/send", Group: auth, Auth: public, Bucket: ratelimit.RLStepUpCodeSend, MountedWhen: FeatureNewDevices,
			Request: DeviceVerificationSendRequest{}, Responses: signedIn, serve: handle((*Service).handleDeviceVerificationSendPOST)},
		{Method: POST, Path: "/device-verification/confirm", Group: auth, Auth: public, Bucket: ratelimit.RLStepUpCode, MountedWhen: FeatureNewDevices,
			Request: DeviceVerificationConfirmRequest{}, Responses: signedIn, serve: handle((*Service).handleDeviceVerificationConfirmPOST)},
		{Method: POST, Path: "/account/recovery/confirm", Group: auth, Auth: public, Bucket: ratelimit.RLPasswordLogin,
			Request: TokenRequest{}, Responses: []Reply{{http.StatusOK, AuthResult{}}, {http.StatusNoContent, nil}}, serve: handle((*Service).handleAccountRecoveryConfirmPOST)},
		{Method: POST, Path: "/passwordless/start", Group: passwordless, Auth: public, Bucket: ratelimit.RLPasswordlessStart,
			Request: PasswordlessStartRequest{}, Responses: replyChallenge, serve: handle((*Service).handlePasswordlessStartPOST)},
		{Method: POST, Path: "/passwordless/confirm", Group: passwordless, Auth: public, Bucket: ratelimit.RLPasswordlessConfirm,
			Request: CodeOrLinkRequest{}, Responses: signedIn, serve: handle((*Service).handlePasswordlessConfirmPOST)},
		{Method: POST, Path: "/passkeys/login/begin", Group: auth, Auth: public, Bucket: ratelimit.RLPasskeyLogin, MountedWhen: FeaturePasskeys,
			Responses: replyOK(assertion{}), serve: handle((*Service).handlePasskeyLoginBeginPOST)},
		{Method: POST, Path: "/passkeys/login/finish", Group: auth, Auth: public, Bucket: ratelimit.RLPasskeyLogin, MountedWhen: FeaturePasskeys,
			Request: WebAuthnCredential{}, Responses: signedIn, serve: handle((*Service).handlePasskeyLoginFinishPOST)},
		// The window a cross-origin iframe opens to create a passkey where
		// the browser refuses it in the frame (Safari): an HTML document.
		{Method: GET, Path: "/passkeys/window", Group: auth, Auth: public, Bucket: ratelimit.RLCapabilitiesRead, MountedWhen: FeaturePasskeys,
			Responses: []Reply{{Status: http.StatusOK}}, serve: handle((*Service).handlePasskeyWindowGET)},
		{Method: POST, Path: "/password/reset/request", Group: auth, Auth: public, Bucket: ratelimit.RLPasswordResetRequest,
			Request: IdentifierRequest{}, Responses: replyAccepted, serve: handle((*Service).handlePasswordResetRequestPOST)},
		{Method: POST, Path: "/password/reset/confirm", Group: auth, Auth: public, Bucket: ratelimit.RLPasswordResetConfirm,
			Request: PasswordResetConfirmRequest{}, Responses: replyNoContent, serve: handle((*Service).handlePasswordResetConfirmPOST)},
		{Method: POST, Path: "/solana/challenge", Group: auth, Auth: public, Bucket: ratelimit.RLSolanaChallenge, MountedWhen: FeatureSolana,
			Request: SolanaChallengeRequest{}, Responses: replyOK(SolanaChallenge{}), serve: handle((*Service).handleSolanaChallengePOST)},
		{Method: POST, Path: "/solana/login", Group: auth, Auth: public, Bucket: ratelimit.RLSolanaLogin, MountedWhen: FeatureSolana,
			Request: SolanaSignInRequest{}, Responses: signedIn, serve: handle((*Service).handleSolanaLoginPOST)},
		// Browser OIDC's JSON half: the login start, and the trade of a
		// callback's one-time code for its AuthResult (no token rides a URL).
		{Method: POST, Path: "/oidc/{provider}/login/start", Group: oidc, Auth: public, Bucket: ratelimit.RLOIDCStart, MountedWhen: FeatureOIDC,
			Request: OIDCLoginStartRequest{}, Responses: replyOK(OIDCStart{}), serve: handle((*Service).handleOIDCLoginStartPOST)},
		{Method: POST, Path: "/oidc/exchange", Group: oidc, Auth: public, Bucket: ratelimit.RLOIDCCallback, MountedWhen: FeatureOIDC,
			Request: OIDCExchangeRequest{}, Responses: signedIn, serve: handle((*Service).handleOIDCExchangePOST)},

		{Method: POST, Path: "/device-keys/enroll/begin", Group: deviceKeys, Auth: public, Bucket: ratelimit.RLDeviceKeyEnrollBegin,
			Request: DeviceKeyEnrollBeginRequest{}, Responses: replyOK(DeviceKeyEnrollment{}), serve: handle((*Service).handleDeviceKeyEnrollBeginPOST)},
		{Method: POST, Path: "/device-keys/enroll/finish", Group: deviceKeys, Auth: public, Bucket: ratelimit.RLDeviceKeyEnrollFinish,
			Request: DeviceKeyEnrollFinishRequest{}, Responses: signedIn, serve: handle((*Service).handleDeviceKeyEnrollFinishPOST)},
		{Method: POST, Path: "/device-keys/login/begin", Group: deviceKeys, Auth: public, Bucket: ratelimit.RLDeviceKeyLoginBegin,
			Request: DeviceKeyLoginBeginRequest{}, Responses: replyOK(DeviceKeyLoginChallenge{}), serve: handle((*Service).handleDeviceKeyLoginBeginPOST)},
		{Method: POST, Path: "/device-keys/login/finish", Group: deviceKeys, Auth: public, Bucket: ratelimit.RLDeviceKeyLoginFinish,
			Request: DeviceKeyLoginFinishRequest{}, Responses: signedIn, serve: handle((*Service).handleDeviceKeyLoginFinishPOST)},
		// Revokes the caller's other device keys: the recovery a new key's
		// email-proven enrollment token may run.
		{Method: DELETE, Path: "/device-keys", Group: deviceKeys, Auth: session, Bucket: ratelimit.RLDeviceKeyManage,
			Responses: replyNoContent, serve: handle((*Service).handleDeviceKeysDELETE)},

		{Method: POST, Path: "/register", Group: registration, Auth: public, Bucket: ratelimit.RLRegisterCreate, MountedWhen: FeatureRegistration,
			Request: RegisterRequest{}, Responses: []Reply{{http.StatusOK, AuthResult{}}, {http.StatusAccepted, CodeChallenge{}}}, serve: handle((*Service).handleRegisterUnifiedPOST)},
		{Method: GET, Path: "/register/availability", Group: registration, Auth: public, Bucket: ratelimit.RLRegisterAvailability,
			Query: AvailabilityQuery{}, Responses: replyOK(Availability{}), serve: handle((*Service).handleRegisterAvailabilityGET)},
		{Method: GET, Path: "/usernames/generate", Group: registration, Auth: public, Bucket: ratelimit.RLRegisterAvailability,
			Responses: replyOK(UsernameCandidate{}), serve: handle((*Service).handleUsernameGenerateGET)},
		{Method: GET, Path: "/usernames/availability", Group: registration, Auth: public, Bucket: ratelimit.RLRegisterAvailability,
			Query: UsernameQuery{}, Responses: replyOK(AvailabilityField{}), serve: handle((*Service).handleUsernameAvailabilityGET)},
		{Method: POST, Path: "/register/abandon", Group: registration, Auth: public, Bucket: ratelimit.RLRegisterAbandon, MountedWhen: FeatureRegistration,
			Request: IdentifierPasswordRequest{}, Responses: replyNoContent, serve: handle((*Service).handlePendingRegistrationAbandonPOST)},

		// Proving an address. Changing the caller's own is PUT /me/email and
		// /me/phone; its code is confirmed here, signed in.
		{Method: POST, Path: "/verify/request", Group: account, Auth: public, Bucket: ratelimit.RLVerifyRequest,
			Request: IdentifierRequest{}, Responses: replyChallenge, serve: handle((*Service).handleVerifyRequestPOST)},
		{Method: POST, Path: "/verify/confirm", Group: account, Auth: optional, Bucket: ratelimit.RLVerifyConfirm,
			Request: VerifyConfirmRequest{}, Responses: []Reply{{http.StatusOK, AuthResult{}}, {http.StatusNoContent, nil}}, serve: handle((*Service).handleVerifyConfirmPOST)},

		// The caller's own account.
		{Method: GET, Path: "/me", Group: account, Auth: required, Bucket: ratelimit.RLMeRead,
			Responses: replyOK(UserProfile{}), serve: handle((*Service).handleMeGET)},
		{Method: PATCH, Path: "/me", Group: account, Auth: session, Bucket: ratelimit.RLMeUpdate,
			Request: ProfileUpdateRequest{}, Responses: replyOK(UserProfile{}), serve: handle((*Service).handleMePATCH)},
		{Method: DELETE, Path: "/me", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeDelete,
			Responses: replyNoContent, serve: handle((*Service).handleMeDELETE)},
		// The group OAuth clients the caller connected (consented to), and
		// disconnecting one.
		{Method: GET, Path: "/me/oauth-consents", Group: account, Auth: required, Bucket: ratelimit.RLMeRead, MountedWhen: FeatureOAuthClients,
			Responses: replyOK(iam.ListPage[iam.OAuthConsent]{}), serve: handle((*Service).handleMeOAuthConsentsGET)},
		{Method: DELETE, Path: "/me/oauth-consents/{client_id}", Group: account, Auth: session, Bucket: ratelimit.RLMeUpdate, MountedWhen: FeatureOAuthClients,
			Responses: replyNoContent, serve: handle((*Service).handleMeOAuthConsentDELETE)},
		// Documents the caller accepted (Config.Agreements), and accepting more.
		{Method: GET, Path: "/me/agreements", Group: account, Auth: required, Bucket: ratelimit.RLMeRead,
			Responses: replyOK(UserAgreements{}), serve: handle((*Service).handleMeAgreementsGET)},
		{Method: POST, Path: "/me/agreements", Group: account, Auth: session, Bucket: ratelimit.RLMeUpdate,
			Request: AgreementsRequest{}, Responses: replyOK(UserAgreements{}), serve: handle((*Service).handleMeAgreementsPOST)},
		{Method: GET, Path: "/me/security", Group: account, Auth: required, Bucket: ratelimit.RLMeRead,
			Responses: replyOK(UserSecurity{}), serve: handle((*Service).handleMeSecurityGET)},
		{Method: GET, Path: "/me/personal-access-tokens", Group: personalTokens, Auth: session, Bucket: ratelimit.RLMeRead,
			Query: PageQuery{}, Responses: replyOK(iam.ListPage[iam.PersonalAccessToken]{}), serve: handle((*Service).handlePersonalTokensGET)},
		{Method: POST, Path: "/me/personal-access-tokens", Group: personalTokens, Auth: session, StepUp: true, Bucket: ratelimit.RLAPIKeyCreate,
			Request: PersonalTokenCreateRequest{}, Responses: replyCreated(iam.PersonalAccessTokenCreated{}), serve: handle((*Service).handlePersonalTokensPOST)},
		{Method: DELETE, Path: "/me/personal-access-tokens/{id}", Group: personalTokens, Auth: session, StepUp: true, Bucket: ratelimit.RLMeUpdate,
			Responses: replyNoContent, serve: handle((*Service).handlePersonalTokensDELETE)},
		{Method: PUT, Path: "/me/password", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMePasswordChange,
			Request: PasswordChangeRequest{}, Responses: replyNoContent, serve: handle((*Service).handleMePasswordPUT)},
		{Method: PUT, Path: "/me/email", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeContactChange,
			Request: EmailChangeRequest{}, Responses: replyChallenge, serve: handle((*Service).handleMeEmailPUT)},
		{Method: PUT, Path: "/me/phone", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeContactChange,
			Request: PhoneChangeRequest{}, Responses: replyChallenge, serve: handle((*Service).handleMePhonePUT)},
		{Method: DELETE, Path: "/me/phone", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeUpdate,
			Responses: replyNoContent, serve: handle((*Service).handleMePhoneDELETE)},
		{Method: GET, Path: "/me/sessions", Group: account, Auth: required, Bucket: ratelimit.RLSessionList,
			Responses: replyOK(iam.ListPage[iam.Session]{}), serve: handle((*Service).handleMeSessionsGET)},
		// Signs out every other session; the caller's stays (logout ends it).
		{Method: DELETE, Path: "/me/sessions", Group: account, Auth: session, Bucket: ratelimit.RLSessionRevokeAll,
			Responses: replyNoContent, serve: handle((*Service).handleMeSessionsDELETE)},
		{Method: DELETE, Path: "/me/sessions/{id}", Group: account, Auth: session, Bucket: ratelimit.RLSessionRevoke,
			Responses: replyNoContent, serve: handle((*Service).handleMeSessionDELETE)},
		{Method: GET, Path: "/me/session-events", Group: account, Auth: required, Bucket: ratelimit.RLSessionList,
			Query: SessionEventQuery{}, Responses: replyOK(iam.ListPage[iam.SessionEvent]{}), serve: handle((*Service).handleMeSessionEventsGET)},
		{Method: DELETE, Path: "/me/providers/{provider}", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeProviderUnlink,
			Responses: replyNoContent, serve: handle((*Service).handleMeProviderDELETE)},
		// Passkeys and device keys in one view; each protocol keeps its own
		// sign-in and enrollment.
		{Method: GET, Path: "/me/sign-in-keys", Group: account, Auth: required, Bucket: ratelimit.RLSessionList,
			Responses: replyOK(iam.ListPage[SignInKey]{}), serve: handle((*Service).handleSignInKeysGET)},
		{Method: PATCH, Path: "/me/sign-in-keys/{id}", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLDeviceKeyManage,
			Request: LabelRequest{}, Responses: replyOK(SignInKey{}), serve: handle((*Service).handleSignInKeyPATCH)},
		{Method: DELETE, Path: "/me/sign-in-keys/{id}", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLDeviceKeyManage,
			Responses: replyNoContent, serve: handle((*Service).handleSignInKeyDELETE)},
		{Method: POST, Path: "/me/passkeys/register/begin", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLPasskeyRegister, MountedWhen: FeaturePasskeys,
			Responses: replyOK(creation{}), serve: handle((*Service).handlePasskeyRegisterBeginPOST)},
		{Method: POST, Path: "/me/passkeys/register/finish", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLPasskeyRegister, MountedWhen: FeaturePasskeys,
			Request: WebAuthnCredential{}, Responses: replyCreated(SignInKey{}), serve: handle((*Service).handlePasskeyRegisterFinishPOST)},
		{Method: POST, Path: "/me/step-up/password", Group: account, Auth: session, Bucket: ratelimit.RLStepUpPassword,
			Request: PasswordRequest{}, Responses: signedIn, serve: handle((*Service).handlePasswordStepUpPOST)},
		{Method: POST, Path: "/me/step-up/2fa/send", Group: account, Auth: session, Bucket: ratelimit.RLStepUp2FASend, MountedWhen: FeatureTwoFactor,
			Request: TwoFactorSendRequest{}, Responses: replyAccepted, serve: handle((*Service).handleTwoFactorStepUpSendPOST)},
		{Method: POST, Path: "/me/step-up/2fa", Group: account, Auth: session, Bucket: ratelimit.RL2FAVerify, MountedWhen: FeatureTwoFactor,
			Request: TwoFactorStepUpRequest{}, Responses: signedIn, serve: handle((*Service).handleTwoFactorStepUpPOST)},
		// Step-up by a code to a proven email or phone, the linked wallet or a
		// passkey (step_up_required's step_up_methods).
		{Method: POST, Path: "/me/step-up/code/send", Group: account, Auth: session, Bucket: ratelimit.RLStepUpCodeSend,
			Request: StepUpCodeSendRequest{}, Responses: replyAccepted, serve: handle((*Service).handleStepUpCodeSendPOST)},
		{Method: POST, Path: "/me/step-up/code", Group: account, Auth: session, Bucket: ratelimit.RLStepUpCode,
			Request: CodeRequest{}, Responses: signedIn, serve: handle((*Service).handleStepUpCodePOST)},
		{Method: POST, Path: "/me/step-up/solana/challenge", Group: account, Auth: session, Bucket: ratelimit.RLStepUpChallenge, MountedWhen: FeatureSolana,
			Responses: replyOK(SolanaChallenge{}), serve: handle((*Service).handleSolanaStepUpChallengePOST)},
		{Method: POST, Path: "/me/step-up/solana", Group: account, Auth: session, Bucket: ratelimit.RLStepUpSignature, MountedWhen: FeatureSolana,
			Request: SolanaSignInRequest{}, Responses: signedIn, serve: handle((*Service).handleSolanaStepUpPOST)},
		{Method: POST, Path: "/me/step-up/passkey/begin", Group: account, Auth: session, Bucket: ratelimit.RLStepUpChallenge, MountedWhen: FeaturePasskeys,
			Responses: replyOK(assertion{}), serve: handle((*Service).handlePasskeyStepUpBeginPOST)},
		{Method: POST, Path: "/me/step-up/passkey", Group: account, Auth: session, Bucket: ratelimit.RLStepUpSignature, MountedWhen: FeaturePasskeys,
			Request: WebAuthnCredential{}, Responses: signedIn, serve: handle((*Service).handlePasskeyStepUpPOST)},
		{Method: POST, Path: "/oidc/{provider}/link/start", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLOIDCStart, MountedWhen: FeatureOIDC,
			Responses: replyOK(OIDCStart{}), serve: handle((*Service).handleOIDCLinkStartPOST)},
		{Method: POST, Path: "/oidc/{provider}/step-up/start", Group: account, Auth: session, Bucket: ratelimit.RLOIDCStart, MountedWhen: FeatureOIDC,
			Request: ReturnToRequest{}, Responses: replyOK(OIDCStart{}), serve: handle((*Service).handleOIDCStepUpStartPOST)},

		// Second factors, listed by GET /me/security. An enrollment token
		// (AuthResult enrollment_required) reaches setup and factors, with no
		// step-up.
		{Method: POST, Path: "/me/passkeys/enroll/begin", Group: account, Auth: session, Bucket: ratelimit.RLPasskeyRegister, MountedWhen: FeaturePasskeys, MFAEnrollmentExempt: true,
			Responses: replyOK(creation{}), serve: handle((*Service).handlePasskeyMFAEnrollBeginPOST)},
		{Method: POST, Path: "/me/passkeys/enroll/finish", Group: account, Auth: session, Bucket: ratelimit.RLPasskeyRegister, MountedWhen: FeaturePasskeys, MFAEnrollmentExempt: true,
			Request: WebAuthnCredential{}, Responses: signedIn, serve: handle((*Service).handlePasskeyMFAEnrollFinishPOST)},
		{Method: POST, Path: "/me/2fa/setup", Group: account, Auth: session, Bucket: ratelimit.RL2FAEnable, MountedWhen: FeatureTwoFactor, MFAEnrollmentExempt: true,
			Request: TwoFactorSetupRequest{}, Responses: replyOK(TwoFactorSetup{}), serve: handle((*Service).handleMe2FASetupPOST)},
		{Method: POST, Path: "/me/2fa/factors", Group: account, Auth: session, Bucket: ratelimit.RL2FAEnable, MountedWhen: FeatureTwoFactor, MFAEnrollmentExempt: true,
			Request: TwoFactorFactorCreateRequest{}, Responses: replyCreated(TwoFactorFactorCreated{}), serve: handle((*Service).handleMe2FAFactorsPOST)},
		{Method: PATCH, Path: "/me/2fa/factors/{id}", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLMeUpdate, MountedWhen: FeatureTwoFactor,
			Request: TwoFactorFactorUpdateRequest{}, Responses: replyOK(TwoFactorFactor{}), serve: handle((*Service).handleMe2FAFactorPATCH)},
		{Method: DELETE, Path: "/me/2fa/factors/{id}", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RL2FADisable, MountedWhen: FeatureTwoFactor,
			Responses: replyNoContent, serve: handle((*Service).handleMe2FAFactorDELETE)},
		{Method: DELETE, Path: "/me/2fa", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RL2FADisable, MountedWhen: FeatureTwoFactor,
			Responses: replyNoContent, serve: handle((*Service).handleMe2FADELETE)},
		{Method: POST, Path: "/me/2fa/backup-codes", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RL2FARegenerateCodes, MountedWhen: FeatureTwoFactor,
			Responses: replyOK(BackupCodes{}), serve: handle((*Service).handleMe2FABackupCodesPOST)},

		{Method: PUT, Path: "/me/solana-wallet", Group: account, Auth: session, StepUp: true, Bucket: ratelimit.RLSolanaLink, MountedWhen: FeatureSolana,
			Request: SolanaSignInRequest{}, Responses: replyOK(authflow.SolanaLinkedAccount{}), serve: handle((*Service).handleMeSolanaWalletPUT)},
		{Method: GET, Path: "/me/groups", Group: account, Auth: required, Bucket: ratelimit.RLMeGroupsRead,
			Query: PageQuery{}, Responses: replyOK(iam.ListPage[iam.Membership]{}), serve: handle((*Service).handleMeGroupsGET)},
		// The caller's role and permissions in one group (?group_id=; root by
		// default), expanded.
		{Method: GET, Path: "/me/permissions", Group: account, Auth: required, Bucket: ratelimit.RLMePermissionsRead,
			Query: PermissionsQuery{}, Responses: replyOK(PermissionSet{}), serve: handle((*Service).handleMePermissionsGET)},
		// The caller's role and permissions in up to 20 groups at once
		// (?group_id=root&group_id=<uuid>), expanded.
		{Method: GET, Path: "/me/permissions/batch", Group: account, Auth: required, Bucket: ratelimit.RLMePermissionsRead,
			Query: PermissionsBatchQuery{}, Responses: replyOK(PermissionBatch{}), serve: handle((*Service).handleMePermissionsBatchGET)},

		// Other people, as anyone may see them, public metadata included:
		// public profile pages need no sign-in.
		{Method: GET, Path: "/users", Group: account, Auth: public, Bucket: ratelimit.RLUsersRead,
			Query: UsersQuery{}, Responses: replyOK(iam.ListPage[iam.PublicUser]{}), serve: handle((*Service).handleUsersGET)},

		// The user directory: reads are gated here; mutations are for signed-in
		// users who signed in recently, and the engine checks their permission
		// (rule ACCT).
		{Method: GET, Path: "/admin/users", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Query: UserListQuery{}, Responses: replyOK(iam.ListPage[iam.UserEntry]{}), serve: handle((*Service).handleAdminUsersListGET)},
		// The users overview: the directory's accounts by UTC day.
		{Method: GET, Path: "/admin/metrics/users", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Query: UserMetricsQuery{}, Responses: replyOK(iam.UserMetrics{}), serve: handle((*Service).handleAdminUserMetricsGET)},
		// Dynamic authority/tenant permission is checked for every page.
		{Method: GET, Path: "/events", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Query: EventQuery{}, Responses: replyOK(iam.EventPage{}), serve: handle((*Service).handleEventsGET)},
		{Method: GET, Path: "/admin/users/{user_id}", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Responses: replyOK(iam.UserEntry{}), serve: handle((*Service).handleAdminUserGET)},
		{Method: PATCH, Path: "/admin/users/{user_id}", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersManage.String(), Bucket: ratelimit.RLAdminWrite,
			Request: AdminUserUpdateRequest{}, Responses: replyOK(iam.UserEntry{}), serve: handle((*Service).handleAdminUserPATCH)},
		{Method: DELETE, Path: "/admin/users/{user_id}", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersDelete.String(), Bucket: ratelimit.RLAdminWrite,
			Responses: replyNoContent, serve: handle((*Service).handleAdminUserDeleteDELETE)},
		{Method: POST, Path: "/admin/users/{user_id}/restore", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersDelete.String(), Bucket: ratelimit.RLAdminWrite,
			Responses: replyNoContent, serve: handle((*Service).handleAdminUserRestorePOST)},
		{Method: PUT, Path: "/admin/users/{user_id}/ban", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersBan.String(), Bucket: ratelimit.RLAdminWrite,
			Request: BanRequest{}, Responses: replyNoContent, serve: handle((*Service).handleAdminUserBanPUT)},
		{Method: DELETE, Path: "/admin/users/{user_id}/ban", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersBan.String(), Bucket: ratelimit.RLAdminWrite,
			Responses: replyNoContent, serve: handle((*Service).handleAdminUserBanDELETE)},
		{Method: GET, Path: "/admin/users/{user_id}/sessions", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Responses: replyOK(iam.ListPage[iam.Session]{}), serve: handle((*Service).handleAdminUserSessionsGET)},
		// Revokes every session and device key of the account.
		{Method: DELETE, Path: "/admin/users/{user_id}/sessions", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersManage.String(), Bucket: ratelimit.RLAdminWrite,
			Responses: replyNoContent, serve: handle((*Service).handleAdminUserSessionsDELETE)},
		{Method: GET, Path: "/admin/users/{user_id}/session-events", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Query: SessionEventQuery{}, Responses: replyOK(iam.ListPage[iam.SessionEvent]{}), serve: handle((*Service).handleAdminUserSessionEventsGET)},
		// Reserved names: listed under root:users:read, released by a person
		// who signed in recently; the engine checks root:users:delete first.
		{Method: GET, Path: "/admin/usernames/reservations", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Query: NameReservationListQuery{}, Responses: replyOK(iam.ListPage[iam.NameReservation]{}), serve: handle((*Service).handleAdminNameReservationsGET)},
		{Method: POST, Path: "/admin/usernames/reservations/release", Group: admin, Auth: session, StepUp: true, Perm: ident.RootUsersDelete.String(), Bucket: ratelimit.RLAdminWrite,
			Request: NameReleaseRequest{}, Responses: replyOK(iam.NameReleaseResult{}), serve: handle((*Service).handleAdminNameReleasePOST)},
		// Each Config.Provisioning target's delivery.
		{Method: GET, Path: "/admin/provisioning/targets", Group: admin, Auth: permission, Perm: usersRead, Bucket: ratelimit.RLAdminRead,
			Responses: replyOK(iam.ListPage[iam.ProvisioningTarget]{}), serve: handle((*Service).handleAdminProvisioningTargetsGET)},

		// The tenant directory (#471). A tenant's ID is stable; its slug is a
		// renamable public name, and a former name keeps resolving for a while.
		// Writes, like the directory's, are for a person who signed in recently.
		{Method: POST, Path: "/admin/tenants", Group: admin, Auth: session, StepUp: true, Perm: ident.RootTenantsManage.String(), Bucket: ratelimit.RLAdminWrite,
			Request: TenantCreateRequest{}, Responses: replyCreated(iam.Tenant{}), serve: rootGated(ident.RootTenantsManage, (*Service).handleAdminTenantCreatePOST)},
		{Method: GET, Path: "/admin/tenants/{tenant_id}", Group: admin, Auth: permission, Perm: ident.RootTenantsRead.String(), Bucket: ratelimit.RLAdminRead,
			Responses: replyOK(iam.Tenant{}), serve: handle((*Service).handleAdminTenantGET)},
		{Method: PATCH, Path: "/admin/tenants/{tenant_id}", Group: admin, Auth: session, StepUp: true, Perm: ident.RootTenantsManage.String(), Bucket: ratelimit.RLAdminWrite,
			Request: TenantRenameRequest{}, Responses: replyOK(iam.Tenant{}), serve: rootGated(ident.RootTenantsManage, (*Service).handleAdminTenantPATCH)},
		{Method: GET, Path: "/admin/tenants/by-slug/{slug}", Group: admin, Auth: permission, Perm: ident.RootTenantsRead.String(), Bucket: ratelimit.RLAdminRead,
			Responses: replyOK(iam.Tenant{}), serve: handle((*Service).handleAdminTenantBySlugGET)},

		// #430: the SPA's half of an OAuth sign-in. The authorize endpoint
		// stores the request and sends the browser to FrontendURL + /authorize;
		// the SPA signs the user in, then approves it for that sign-in (a
		// one-time code back to the client) or declines it.
		{Method: GET, Path: "/oauth2/authorizations/{authorization_id}", Group: as, Auth: public, Bucket: ratelimit.RLOAuthAuthorization, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(OAuthAuthorizationRequest{}), serve: handle((*Service).handleOAuthAuthorizationGET)},
		{Method: POST, Path: "/oauth2/authorizations/{authorization_id}/approve", Group: as, Auth: session, Bucket: ratelimit.RLOAuthAuthorization, MountedWhen: FeatureAuthorizationServer,
			Request: OAuthApproveRequest{}, Responses: replyOK(OAuthAuthorizationResult{}), serve: handle((*Service).handleOAuthAuthorizationApprovePOST)},
		{Method: POST, Path: "/oauth2/authorizations/{authorization_id}/decline", Group: as, Auth: public, Bucket: ratelimit.RLOAuthAuthorization, MountedWhen: FeatureAuthorizationServer,
			Request: OAuthAuthorizationDeclineRequest{}, Responses: replyOK(OAuthAuthorizationResult{}), serve: handle((*Service).handleOAuthAuthorizationDeclinePOST)},

		// Group management: each route resolves {group_id} (`root` is the root
		// group), refuses a group whose persona lacks the route, and checks
		// Perm in the group. A root-group change needs a recent sign-in.
		{Method: GET, Path: "/groups/{group_id}/members", Group: groups, Auth: permission, Perm: routeGroupMembersList.catalogPermission(), Bucket: ratelimit.RLGroupRead,
			Query: MemberListQuery{}, Responses: replyOK(iam.ListPage[iam.GroupMember]{}), serve: groupEndpoint(routeGroupMembersList)},
		// {kind} is `users`; the segment leaves room for other subject kinds.
		{Method: PUT, Path: "/groups/{group_id}/members/{kind}/{id}", Group: groups, Auth: permission, Perm: routeGroupMemberSet.catalogPermission(), Bucket: ratelimit.RLGroupWrite,
			Request: MemberRoleRequest{}, Responses: replyOK(iam.GroupMember{}), serve: groupEndpoint(routeGroupMemberSet)},
		{Method: DELETE, Path: "/groups/{group_id}/members/{kind}/{id}", Group: groups, Auth: permission, Perm: routeGroupMemberRem.catalogPermission(), Bucket: ratelimit.RLGroupWrite,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupMemberRem)},
		// The roles assignable in the group: declared, then its custom roles.
		{Method: GET, Path: "/groups/{group_id}/roles", Group: groups, Auth: permission, Perm: routeGroupRolesList.catalogPermission(), Bucket: ratelimit.RLGroupRead,
			Responses: replyOK(iam.ListPage[iam.GroupRole]{}), serve: groupEndpoint(routeGroupRolesList)},
		// {role} is role text, `<persona>:<name>`.
		{Method: GET, Path: "/groups/{group_id}/roles/{role}", Group: groups, Auth: permission, Perm: routeGroupRoleGet.catalogPermission(), Bucket: ratelimit.RLGroupRead,
			Responses: replyOK(iam.GroupRole{}), serve: groupEndpoint(routeGroupRoleGet)},
		{Method: POST, Path: "/groups/{group_id}/roles", Group: groups, Auth: permission, Perm: routeGroupRoleCreate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureCustomRoles,
			Request: GroupRoleCreateRequest{}, Responses: replyCreated(iam.GroupRole{}), serve: groupEndpoint(routeGroupRoleCreate)},
		{Method: PATCH, Path: "/groups/{group_id}/roles/{role}", Group: groups, Auth: permission, Perm: routeGroupRoleUpdate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureCustomRoles,
			Request: GroupRoleUpdateRequest{}, Responses: replyOK(iam.GroupRole{}), serve: groupEndpoint(routeGroupRoleUpdate)},
		{Method: DELETE, Path: "/groups/{group_id}/roles/{role}", Group: groups, Auth: permission, Perm: routeGroupRoleDelete.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureCustomRoles,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupRoleDelete)},
		{Method: GET, Path: "/groups/{group_id}/invitations", Group: invitations, Auth: permission, Perm: routeGroupInvitesList.catalogPermission(), Bucket: ratelimit.RLGroupRead,
			Query: PageQuery{}, Responses: replyOK(iam.ListPage[iam.Invitation]{}), serve: groupEndpoint(routeGroupInvitesList)},
		// A link answers its code once (201), as does an email invitation
		// where email is unavailable; an emailed one answers 202 whoever
		// holds the address.
		{Method: POST, Path: "/groups/{group_id}/invitations", Group: invitations, Auth: permission, Perm: routeGroupInviteAdd.catalogPermission(), Bucket: ratelimit.RLInviteCreate,
			Request: InvitationCreateRequest{}, Responses: []Reply{{http.StatusCreated, iam.InvitationCreated{}}, {http.StatusAccepted, nil}}, serve: groupEndpoint(routeGroupInviteAdd)},
		{Method: DELETE, Path: "/groups/{group_id}/invitations/{id}", Group: invitations, Auth: permission, Perm: routeGroupInviteRem.catalogPermission(), Bucket: ratelimit.RLGroupWrite,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupInviteRem)},
		{Method: GET, Path: "/groups/{group_id}/oauth-clients", Group: groups, Auth: permission, Perm: routeGroupOAuthList.catalogPermission(), Bucket: ratelimit.RLGroupRead, MountedWhen: FeatureOAuthClients,
			Responses: replyOK(iam.ListPage[iam.OAuthClient]{}), serve: groupEndpoint(routeGroupOAuthList)},
		{Method: POST, Path: "/groups/{group_id}/oauth-clients", Group: groups, Auth: permission, Perm: routeGroupOAuthCreate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureOAuthClients,
			Request: iam.NewOAuthClient{}, Responses: replyCreated(iam.OAuthClientCreated{}), serve: groupEndpoint(routeGroupOAuthCreate)},
		{Method: GET, Path: "/groups/{group_id}/oauth-clients/{client_id}", Group: groups, Auth: permission, Perm: routeGroupOAuthGet.catalogPermission(), Bucket: ratelimit.RLGroupRead, MountedWhen: FeatureOAuthClients,
			Responses: replyOK(iam.OAuthClient{}), serve: groupEndpoint(routeGroupOAuthGet)},
		{Method: PATCH, Path: "/groups/{group_id}/oauth-clients/{client_id}", Group: groups, Auth: permission, Perm: routeGroupOAuthUpdate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureOAuthClients,
			Request: iam.OAuthClientUpdate{}, Responses: replyOK(iam.OAuthClient{}), serve: groupEndpoint(routeGroupOAuthUpdate)},
		{Method: POST, Path: "/groups/{group_id}/oauth-clients/{client_id}/secret", Group: groups, Auth: permission, Perm: routeGroupOAuthSecret.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureOAuthClients,
			Responses: replyCreated(OAuthClientSecret{}), serve: groupEndpoint(routeGroupOAuthSecret)},
		{Method: DELETE, Path: "/groups/{group_id}/oauth-clients/{client_id}", Group: groups, Auth: permission, Perm: routeGroupOAuthDelete.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureOAuthClients,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupOAuthDelete)},
		{Method: GET, Path: "/groups/{group_id}/api-keys", Group: groups, Auth: permission, Perm: routeGroupAPIKeysList.catalogPermission(), Bucket: ratelimit.RLGroupRead, MountedWhen: FeatureAPIKeys,
			Query: PageQuery{}, Responses: replyOK(iam.ListPage[iam.APIKey]{}), serve: groupEndpoint(routeGroupAPIKeysList)},
		{Method: POST, Path: "/groups/{group_id}/api-keys", Group: groups, Auth: permission, Perm: routeGroupAPIKeyMint.catalogPermission(), Bucket: ratelimit.RLAPIKeyCreate, MountedWhen: FeatureAPIKeys,
			Request: APIKeyCreateRequest{}, Responses: replyCreated(iam.APIKeyCreated{}), serve: groupEndpoint(routeGroupAPIKeyMint)},
		{Method: DELETE, Path: "/groups/{group_id}/api-keys/{id}", Group: groups, Auth: permission, Perm: routeGroupAPIKeyRev.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureAPIKeys,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupAPIKeyRev)},
		// A backend's signing keys for RFC 7523 assertions (its customer
		// tokens): a JWKS URL or static keys, each with a kid.
		{Method: GET, Path: "/groups/{group_id}/remote-applications", Group: groups, Auth: permission, Perm: routeGroupAppsList.catalogPermission(), Bucket: ratelimit.RLGroupRead, MountedWhen: FeatureRemoteApplications,
			Query: PageQuery{}, Responses: replyOK(iam.ListPage[RemoteApplication]{}), serve: groupEndpoint(routeGroupAppsList)},
		{Method: POST, Path: "/groups/{group_id}/remote-applications", Group: groups, Auth: permission, Perm: routeGroupAppCreate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureRemoteApplications,
			Request: RemoteApplicationCreateRequest{}, Responses: replyCreated(RemoteApplication{}), serve: groupEndpoint(routeGroupAppCreate)},
		{Method: PATCH, Path: "/groups/{group_id}/remote-applications/{id}", Group: groups, Auth: permission, Perm: routeGroupAppUpdate.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureRemoteApplications,
			Request: RemoteApplicationUpdateRequest{}, Responses: replyOK(RemoteApplication{}), serve: groupEndpoint(routeGroupAppUpdate)},
		{Method: DELETE, Path: "/groups/{group_id}/remote-applications/{id}", Group: groups, Auth: permission, Perm: routeGroupAppDelete.catalogPermission(), Bucket: ratelimit.RLGroupWrite, MountedWhen: FeatureRemoteApplications,
			Responses: replyNoContent, serve: groupEndpoint(routeGroupAppDelete)},
		{Method: POST, Path: "/invitations/redeem", Group: invitations, Auth: session, Bucket: ratelimit.RLInviteRedeem,
			Request: InvitationRedeemRequest{}, Responses: replyOK(iam.Membership{}), serve: handle((*Service).handleInvitationRedeemPOST)},
		// The first administrator: a setup link's token creates the owner,
		// then signs in as /password/login does.
		{Method: POST, Path: "/setup", Group: iam.RouteSetup, Auth: public, Bucket: ratelimit.RLInviteRedeem,
			Request: SetupRequest{}, Responses: signedIn, serve: handle((*Service).handleSetupPOST)},

		// Browser OIDC: navigations and the provider's one callback, which
		// completes a login, link or step-up alike. A callback asked for JSON
		// answers the AuthResult; a redirect or popup carries a one-time code
		// for POST /oidc/exchange.
		{Method: GET, Path: "/{provider}/login", Surface: SurfaceOIDC, Group: oidc, Auth: public, Bucket: ratelimit.RLOIDCStart, MountedWhen: FeatureOIDC,
			Query: OIDCLoginQuery{}, Responses: []Reply{{Status: http.StatusFound}}, serve: handle((*Service).handleOIDCLoginGET)},
		{Method: GET, Path: "/{provider}/callback", Surface: SurfaceOIDC, Group: oidc, Auth: public, Bucket: ratelimit.RLOIDCCallback, MountedWhen: FeatureOIDC,
			Query: OIDCCallbackQuery{}, Responses: oidcCallbackReplies, serve: handle((*Service).handleOIDCCallbackGET)},
		// response_mode=form_post providers (Apple) deliver the same response
		// as a cross-site POST body (#295).
		{Method: POST, Path: "/{provider}/callback", Surface: SurfaceOIDC, Group: oidc, Auth: public, Bucket: ratelimit.RLOIDCCallback, MountedWhen: FeatureOIDC,
			Responses: oidcCallbackReplies, serve: handle((*Service).handleOIDCCallbackGET)},

		// #430: the authorization server's protocol endpoints, beneath the
		// issuer's path. Errors are OAuth's {error, error_description}; the
		// browser endpoints redirect.
		{Method: GET, Path: iam.OpenIDConfigurationPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthMetadata, MountedWhen: FeatureAuthorizationServer, CacheControl: "public, max-age=300",
			Responses: replyOK(OAuthServerMetadata{}), serve: handle((*Service).handleOAuthMetadata)},
		{Method: GET, Path: iam.AuthorizationServerMetadataPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthMetadata, MountedWhen: FeatureAuthorizationServer, CacheControl: "public, max-age=300",
			Responses: replyOK(OAuthServerMetadata{}), serve: handle((*Service).handleOAuthMetadata)},
		{Method: GET, Path: iam.OAuthAuthorizePath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthAuthorize, MountedWhen: FeatureAuthorizationServer,
			Query: OAuthAuthorizeParams{}, Responses: oauthRedirectReply, serve: handle((*Service).handleOAuthAuthorize)},
		{Method: POST, Path: iam.OAuthAuthorizePath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthAuthorize, MountedWhen: FeatureAuthorizationServer,
			Form: OAuthAuthorizeParams{}, Responses: oauthRedirectReply, serve: handle((*Service).handleOAuthAuthorize)},
		{Method: POST, Path: iam.OAuthTokenPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthToken, MountedWhen: FeatureTokenEndpoint,
			Form: OAuthTokenParams{}, Responses: replyOK(authflow.OAuthTokens{}), serve: handle((*Service).handleOAuthToken)},
		{Method: OPTIONS, Path: iam.OAuthTokenPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthToken, MountedWhen: FeatureTokenEndpoint,
			Responses: replyNoContent, serve: handle((*Service).handleOAuthPreflight)},
		{Method: POST, Path: iam.OAuthRevocationPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthToken, MountedWhen: FeatureAuthorizationServer,
			Form: OAuthRevokeParams{}, Responses: []Reply{{Status: http.StatusOK}}, serve: handle((*Service).handleOAuthRevoke)},
		{Method: OPTIONS, Path: iam.OAuthRevocationPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthToken, MountedWhen: FeatureAuthorizationServer,
			Responses: replyNoContent, serve: handle((*Service).handleOAuthPreflight)},
		{Method: GET, Path: iam.OAuthUserInfoPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthUserInfo, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(map[string]any{}), serve: handle((*Service).handleOAuthUserInfo)},
		{Method: POST, Path: iam.OAuthUserInfoPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthUserInfo, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(map[string]any{}), serve: handle((*Service).handleOAuthUserInfo)},
		{Method: OPTIONS, Path: iam.OAuthUserInfoPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthUserInfo, MountedWhen: FeatureAuthorizationServer,
			Responses: replyNoContent, serve: handle((*Service).handleOAuthPreflight)},
		{Method: GET, Path: iam.OAuthEndSessionPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthEndSession, MountedWhen: FeatureAuthorizationServer,
			Query: OAuthEndSessionParams{}, Responses: oauthRedirectReply, serve: handle((*Service).handleOAuthEndSession)},
		{Method: POST, Path: iam.OAuthEndSessionPath, Surface: SurfaceOAuth, Group: as, Auth: public, Bucket: ratelimit.RLOAuthEndSession, MountedWhen: FeatureAuthorizationServer,
			Form: OAuthEndSessionParams{}, Responses: oauthRedirectReply, serve: handle((*Service).handleOAuthEndSession)},

		// #441: the read-only SCIM 2.0 service provider (RFC 7644), beneath
		// the issuer's path, for a client-credentials token with scope
		// scim:read (config.SCIMResource). Writes answer 501.
		{Method: GET, Path: "/scim/v2/ServiceProviderConfig", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.ServiceProviderConfig{}), serve: scimRead((*Service).handleSCIMServiceProviderConfig)},
		{Method: GET, Path: "/scim/v2/ResourceTypes", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.ListResponse[scim.ResourceType]{}), serve: scimRead((*Service).handleSCIMResourceTypes)},
		{Method: GET, Path: "/scim/v2/ResourceTypes/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.ResourceType{}), serve: scimRead((*Service).handleSCIMResourceType)},
		{Method: GET, Path: "/scim/v2/Schemas", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.ListResponse[scim.SchemaDoc]{}), serve: scimRead((*Service).handleSCIMSchemas)},
		{Method: GET, Path: "/scim/v2/Schemas/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.SchemaDoc{}), serve: scimRead((*Service).handleSCIMSchema)},
		{Method: GET, Path: "/scim/v2/Users", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Query: SCIMUsersQuery{}, Responses: replyOK(scim.ListResponse[scim.User]{}), serve: scimRead((*Service).handleSCIMUsers)},
		{Method: GET, Path: "/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			Responses: replyOK(scim.User{}), serve: scimRead((*Service).handleSCIMUser)},
		{Method: POST, Path: "/scim/v2/Users", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			serve: scimRead((*Service).handleSCIMReadOnly)},
		{Method: PUT, Path: "/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			serve: scimRead((*Service).handleSCIMReadOnly)},
		{Method: PATCH, Path: "/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			serve: scimRead((*Service).handleSCIMReadOnly)},
		{Method: DELETE, Path: "/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			serve: scimRead((*Service).handleSCIMReadOnly)},
		{Method: POST, Path: "/scim/v2/Bulk", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureAuthorizationServer,
			serve: scimRead((*Service).handleSCIMReadOnly)},

		// #447: a group's directory of its remote applications' users, a SCIM
		// 2.0 service provider (RFC 7644) beneath the issuer's path. The
		// credential names the tenant: an API key bound to a remote
		// application, or the application's own token.
		{Method: GET, Path: "/directory/scim/v2/ServiceProviderConfig", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.ServiceProviderConfig{}), serve: handle((*Service).handleDirectoryServiceProviderConfig)},
		{Method: GET, Path: "/directory/scim/v2/ResourceTypes", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.ListResponse[scim.ResourceType]{}), serve: handle((*Service).handleDirectoryResourceTypes)},
		{Method: GET, Path: "/directory/scim/v2/ResourceTypes/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.ResourceType{}), serve: handle((*Service).handleDirectoryResourceType)},
		{Method: GET, Path: "/directory/scim/v2/Schemas", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.ListResponse[scim.SchemaDoc]{}), serve: handle((*Service).handleDirectorySchemas)},
		{Method: GET, Path: "/directory/scim/v2/Schemas/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.SchemaDoc{}), serve: handle((*Service).handleDirectorySchema)},
		{Method: GET, Path: "/directory/scim/v2/Users", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Query: SCIMUsersQuery{}, Responses: replyOK(scim.ListResponse[scim.User]{}), serve: scimDirectory(false, (*Service).handleDirectoryUsers)},
		{Method: GET, Path: "/directory/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMRead, MountedWhen: FeatureRemoteApplications,
			Responses: replyOK(scim.User{}), serve: scimDirectory(false, (*Service).handleDirectoryUser)},
		{Method: POST, Path: "/directory/scim/v2/Users", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMWrite, MountedWhen: FeatureRemoteApplications,
			Request: scim.User{}, Responses: replyCreated(scim.User{}), serve: scimDirectory(true, (*Service).handleDirectoryCreate)},
		{Method: PUT, Path: "/directory/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMWrite, MountedWhen: FeatureRemoteApplications,
			Request: scim.User{}, Responses: replyOK(scim.User{}), serve: scimDirectory(true, (*Service).handleDirectoryReplace)},
		{Method: PATCH, Path: "/directory/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMWrite, MountedWhen: FeatureRemoteApplications,
			Request: scim.PatchRequest{}, Responses: replyOK(scim.User{}), serve: scimDirectory(true, (*Service).handleDirectoryPatch)},
		{Method: DELETE, Path: "/directory/scim/v2/Users/{id}", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMWrite, MountedWhen: FeatureRemoteApplications,
			Responses: replyNoContent, serve: scimDirectory(true, (*Service).handleDirectoryDelete)},
		{Method: POST, Path: "/directory/scim/v2/Bulk", Surface: SurfaceSCIM, Group: scimGroup, Auth: public, Bucket: ratelimit.RLSCIMWrite, MountedWhen: FeatureRemoteApplications,
			Request: scim.BulkRequest{}, Responses: replyOK(scim.BulkResponse{}), serve: scimDirectory(true, (*Service).handleDirectoryBulk)},
	}
}

// oauthRedirectReply: the browser endpoints answer 303 See Other.
var oauthRedirectReply = []Reply{{Status: http.StatusSeeOther}}

// A callback redirects to the frontend, a step-up's return_to or the popup
// document; asked for JSON it answers the AuthResult, or 204 for a linked
// provider.
var oidcCallbackReplies = []Reply{{Status: http.StatusFound}, {http.StatusOK, AuthResult{}}, {Status: http.StatusNoContent}}

package authflow

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/open-rails/authkit/devicekey"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/jws"
)

// OAuthAuthorization is a validated authorization request waiting for its
// user: the authorize endpoint stores it, the SPA signs the user in and
// approves or declines it.
type OAuthAuthorization struct {
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri"`
	State         string   `json:"state,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	Scopes        []string `json:"scopes"`
	Resource      string   `json:"resource,omitempty"`
	CodeChallenge string   `json:"code_challenge"`
	Prompt        []string `json:"prompt,omitempty"`
	MaxAge        *int64   `json:"max_age,omitempty"`
	LoginHint     string   `json:"login_hint,omitempty"`
	// DPoPJKT binds the code to a DPoP key (RFC 9449 §10): its redemption
	// must prove that key.
	DPoPJKT   string    `json:"dpop_jkt,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OAuthGrantDecision is the host authorizer's checked decision on a
// jwt-bearer grant: the operations, a lifetime cap, extra access-token
// claims and the invoker.
type OAuthGrantDecision struct {
	AuthorizationDetails json.RawMessage
	MaxLifetime          time.Duration
	Claims               map[string]any
	Invoker              string
}

// OAuthGrant is what an authorization code stands for: the approved request
// and the sign-in that approved it.
type OAuthGrant struct {
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri"`
	CodeChallenge string   `json:"code_challenge"`
	Nonce         string   `json:"nonce,omitempty"`
	Scopes        []string `json:"scopes"`
	Resource      string   `json:"resource,omitempty"`
	UserID        string   `json:"user_id"`
	SessionID     string   `json:"session_id"`
	AuthTime      int64    `json:"auth_time"`
	AMR           []string `json:"amr"`
	ACR           string   `json:"acr"`
	DPoPJKT       string   `json:"dpop_jkt,omitempty"`
	// ConsentAt is when the user's consent to a third-party client was
	// granted: the code and its tokens end with that consent.
	ConsentAt *time.Time `json:"consent_at,omitempty"`
}

// OAuthCodeExchange is an authorization_code token request from an
// authenticated (or public) client.
type OAuthCodeExchange struct {
	ClientID     string
	Code         string
	RedirectURI  string
	CodeVerifier string
	// Resource is the request's resource parameter; "" takes the authorized
	// one.
	Resource string
	// JKT is the thumbprint of the request's DPoP proof key; "" without
	// DPoP. The tokens are bound to it.
	JKT string
}

// OAuthRefresh is a refresh_token token request.
type OAuthRefresh struct {
	ClientID     string
	RefreshToken string
	// Scopes narrows the family's scopes; nil keeps them.
	Scopes   []string
	Resource string
	JKT      string
}

// OAuthTokenExchange is an RFC 8693 token exchange request: the user's
// AuthKit access token for an access token to a resource.
type OAuthTokenExchange struct {
	ClientID           string
	SubjectToken       string
	SubjectTokenType   string
	RequestedTokenType string
	Resource           string
	Scopes             []string
	JKT                string
	// GroupID binds the token to one group (group_id); "" binds none.
	GroupID string
}

// OAuthClientCredentials is a client_credentials token request.
type OAuthClientCredentials struct {
	ClientID string
	Resource string
	Scopes   []string
	JKT      string
}

// RFC 8693 token type identifiers.
const (
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
)

// OAuthTokens is a token endpoint answer (RFC 6749 §5.1). Absent members
// are omitted, as the protocol expects.
type OAuthTokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	// IssuedTokenType answers a token exchange (RFC 8693 §2.2.1).
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	// AuthorizationDetails is what the access token was granted (RFC 9396
	// §7.1).
	AuthorizationDetails json.RawMessage `json:"authorization_details,omitempty"`
}

// OAuthEndSession is an RP-initiated logout request.
type OAuthEndSession struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

// OAuthError is an OAuth 2.0 protocol error (RFC 6749 §4.1.2.1, §5.2): the
// error code a client branches on and a human-readable description.
type OAuthError struct {
	Code        string
	Description string
	// Status is the HTTP status for a direct (non-redirect) answer; 0 means
	// 400.
	Status int
	// Reason is a stable machine-readable cause beside Code ("reason"),
	// which the jwt-bearer grant sets.
	Reason string
}

func (e *OAuthError) Error() string { return fmt.Sprintf("oauth: %s: %s", e.Code, e.Description) }

// HTTPStatus is the status a direct answer carries.
func (e *OAuthError) HTTPStatus() int {
	if e.Status == 0 {
		return http.StatusBadRequest
	}
	return e.Status
}

// OAuth error codes AuthKit answers.
const (
	OAuthInvalidRequest          = "invalid_request"
	OAuthInvalidClient           = "invalid_client"
	OAuthInvalidGrant            = "invalid_grant"
	OAuthUnauthorizedClient      = "unauthorized_client"
	OAuthUnsupportedGrantType    = "unsupported_grant_type"
	OAuthUnsupportedResponseType = "unsupported_response_type"
	OAuthInvalidScope            = "invalid_scope"
	OAuthInvalidTarget           = "invalid_target"
	OAuthAccessDenied            = "access_denied"
	OAuthLoginRequired           = "login_required"
	OAuthInteractionRequired     = "interaction_required"
	OAuthConsentRequired         = "consent_required"
	OAuthRequestNotSupported     = "request_not_supported"
	OAuthRequestURINotSupported  = "request_uri_not_supported"
	OAuthInvalidToken            = "invalid_token"
	OAuthInvalidDPoPProof        = "invalid_dpop_proof"
	OAuthUseDPoPNonce            = "use_dpop_nonce"
	OAuthUnsupportedTokenType    = "unsupported_token_type"
	OAuthServerError             = "server_error"
	OAuthTemporarilyUnavailable  = "temporarily_unavailable"
	// OAuthInvalidAuthorizationDetails is RFC 9396 §5's.
	OAuthInvalidAuthorizationDetails = "invalid_authorization_details"
)

// NewOAuthError builds an OAuthError.
func NewOAuthError(code, description string) *OAuthError {
	return &OAuthError{Code: code, Description: description}
}

// OAuthClient is a client of the authorization server: one Config declares
// (first-party, Group nil), or one a group registered at run time
// (third-party: its users consent to each scope, and its tokens act only in
// its group).
type OAuthClient struct {
	config.OAuthClientConfig
	Group *GroupClient
}

// GroupClient is what a group-registered client adds.
type GroupClient struct {
	GroupID              string
	AuthMethod           iam.OAuthClientAuthMethod
	JWKSURI              string
	Scopes               []string
	BackchannelLogoutURI string
	LogoURI              string
	ClientURI            string
	PolicyURI            string
	TOSURI               string
	UpdatedAt            time.Time
}

// ClientAssertionType is RFC 7523 §2.2's client_assertion_type.
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// ThirdParty reports whether the client is a group's, whose users consent.
func (c OAuthClient) ThirdParty() bool { return c.Group != nil }

// AuthMethod returns the normalized token-endpoint authentication method for
// both third-party group clients and first-party configured clients.
func (c OAuthClient) AuthMethod() iam.OAuthClientAuthMethod {
	if c.Group != nil {
		return c.Group.AuthMethod
	}
	if config.OAuthClientConfidential(c.OAuthClientConfig) {
		return iam.OAuthClientSecretBasic
	}
	return iam.OAuthClientNone
}

// RFC 9396 authorization_details bounds, as requested and as decided.
const (
	MaxAuthorizationDetailsBytes = 8 << 10
	maxAuthorizationDetails      = 64
)

// ParseAuthorizationDetails validates an authorization_details parameter
// against the types a client declares: a JSON array of objects, each with
// one of those types. It returns the array re-encoded; nil for "".
func ParseAuthorizationDetails(raw string, allowed []string) (json.RawMessage, *OAuthError) {
	if raw == "" {
		return nil, nil
	}
	invalid := func(description string) (json.RawMessage, *OAuthError) {
		return nil, NewOAuthError(OAuthInvalidAuthorizationDetails, description)
	}
	if len(allowed) == 0 {
		return invalid("the client may not request authorization_details")
	}
	if len(raw) > MaxAuthorizationDetailsBytes {
		return invalid("authorization_details is too long")
	}
	_, types, err := authorizationDetails([]byte(raw))
	if err != nil {
		return invalid(err.Error())
	}
	for _, typ := range types {
		if !slices.Contains(allowed, typ) {
			return invalid("the client may not request authorization_details of type " + strconv.Quote(typ))
		}
	}
	return CompactAuthorizationDetails([]byte(raw))
}

// CompactAuthorizationDetails checks raw's shape and returns it re-encoded
// from what was checked: a repeated member keeps only the value read.
func CompactAuthorizationDetails(raw []byte) (json.RawMessage, *OAuthError) {
	if len(raw) > MaxAuthorizationDetailsBytes {
		return nil, NewOAuthError(OAuthInvalidAuthorizationDetails, "authorization_details is too long")
	}
	items, _, err := authorizationDetails(raw)
	if err != nil {
		return nil, NewOAuthError(OAuthInvalidAuthorizationDetails, err.Error())
	}
	out, err := json.Marshal(items)
	if err != nil {
		return nil, NewOAuthError(OAuthInvalidAuthorizationDetails, "authorization_details is not JSON")
	}
	return out, nil
}

// authorizationDetails checks the RFC 9396 §2 shape (a non-empty array of
// objects, each with a string type) and returns the objects and their types.
func authorizationDetails(raw []byte) ([]map[string]json.RawMessage, []string, error) {
	var items []map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&items); err != nil || dec.More() {
		return nil, nil, errors.New("authorization_details must be a JSON array of objects")
	}
	if len(items) == 0 || len(items) > maxAuthorizationDetails {
		return nil, nil, fmt.Errorf("authorization_details must hold 1 to %d objects", maxAuthorizationDetails)
	}
	types := make([]string, 0, len(items))
	for _, item := range items {
		var typ string
		if item == nil || json.Unmarshal(item["type"], &typ) != nil || typ == "" {
			return nil, nil, errors.New("each authorization_details object needs a string type")
		}
		types = append(types, typ)
	}
	return items, types, nil
}

// NarrowsAuthorizationDetails reports whether every entry of narrowed is one
// of granted's, member order aside (numbers compare as written): a narrowing
// drops entries, never adds or changes one.
func NarrowsAuthorizationDetails(granted, narrowed json.RawMessage) bool {
	decode := func(raw json.RawMessage) ([]any, bool) {
		var items []any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		return items, dec.Decode(&items) == nil
	}
	have, ok1 := decode(granted)
	want, ok2 := decode(narrowed)
	if !ok1 || !ok2 {
		return false
	}
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h any) bool { return reflect.DeepEqual(h, w) }) {
			return false
		}
	}
	return true
}

// RFC 7523 §2.1 JWT-bearer grant with a device-key capability (#437): a
// workload signs a short-lived assertion with its own ML-DSA-65 AKP key,
// carried in the header, proves the same key with DPoP, and embeds a
// capability one of the user's device keys signed offline (ML-DSA-65) for
// that key: the operations it may do for the user on one resource until the
// capability expires.

// OAuthJWTBearer is a jwt-bearer token request: Assertion, and JKT, the key
// the request's DPoP proof proved ("" without one).
type OAuthJWTBearer struct {
	ClientID  string
	Assertion string
	Resource  string
	Scopes    []string
	JKT       string
}

const (
	// MaxAssertionLifetime bounds an assertion's exp from now.
	MaxAssertionLifetime = 5 * time.Minute
	// MaxRemoteAssertionLifetime bounds a remote application's assertion
	// (RFC 7523 §3: an exp unreasonably far ahead is refused).
	MaxRemoteAssertionLifetime = 2 * time.Minute
	// AssertionSkew is the clock skew allowed on exp, nbf and iat.
	AssertionSkew = 30 * time.Second

	maxAssertionBytes = 32 << 10
)

// Reasons a jwt-bearer refusal carries (OAuthError.Reason).
const (
	ReasonAssertionInvalid  = "assertion_invalid"
	ReasonAssertionReplayed = "assertion_replayed"
	ReasonCapabilityInvalid = "capability_invalid"
	ReasonCapabilityExpired = "capability_expired"
	ReasonDeviceKeyRevoked  = "device_key_revoked"
	ReasonKeyMismatch       = "key_mismatch"
	ReasonUserUnavailable   = "user_unavailable"
	ReasonRefused           = "refused"
)

// JWTBearerRefusal is invalid_grant with reason.
func JWTBearerRefusal(reason, description string) *OAuthError {
	return &OAuthError{Code: OAuthInvalidGrant, Description: description, Reason: reason}
}

// Assertion is a verified jwt-bearer assertion: the workload key that signed
// it (JKT), its claims, and the capability it carries, unverified.
type Assertion struct {
	JKT        string
	Subject    string
	ID         string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Claims     map[string]json.RawMessage
	Capability string
}

// Capability is a verified capability.
type Capability struct {
	UserID               string
	DeviceKeyID          string
	Audience             string
	JKT                  string
	AuthorizationDetails json.RawMessage
	ID                   string
	IssuedAt             time.Time
	ExpiresAt            time.Time
	Claims               map[string]json.RawMessage
}

var (
	assertionClaims  = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", devicekey.CapabilityClaim}
	capabilityClaims = []string{"sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "authorization_details"}
)

// ParseJWTBearerAssertion verifies raw for clientID at tokenEndpoint: its
// ML-DSA-65 signature by the AKP key its header carries (typ, when present,
// "JWT"), iss the client, a sub, aud the token endpoint alone, exp no
// further than MaxAssertionLifetime ahead, a jti of 16-128 characters, and a
// capability. The jti's replay is the caller's to check.
func ParseJWTBearerAssertion(raw, clientID, tokenEndpoint string, now time.Time) (Assertion, *OAuthError) {
	invalid := func(description string) (Assertion, *OAuthError) {
		return Assertion{}, JWTBearerRefusal(ReasonAssertionInvalid, description)
	}
	if raw == "" {
		return Assertion{}, NewOAuthError(OAuthInvalidRequest, "assertion is required")
	}
	if len(raw) > maxAssertionBytes {
		return invalid("the assertion is too large")
	}
	parsed, err := jws.Parse(raw)
	if err != nil {
		return invalid("the assertion must be a JWT")
	}
	jkt, err := parsed.VerifyEmbeddedMLDSA65()
	if err != nil {
		return invalid("the assertion must be signed with ML-DSA-65 by the AKP key in its jwk header")
	}
	for name, value := range parsed.Header {
		switch {
		case name == "alg", name == "jwk":
		case name == "typ" && strings.EqualFold(jws.String(value), "JWT"):
		default:
			return invalid("the assertion header may carry only alg, jwk and typ JWT")
		}
	}
	c := parsed.Claims
	a := Assertion{JKT: jkt, Subject: jws.String(c["sub"]), ID: jws.String(c["jti"]), Capability: jws.String(c[devicekey.CapabilityClaim])}
	switch {
	case jws.String(c["iss"]) != clientID:
		return invalid("the assertion's iss must be the client_id")
	case !printable(a.Subject, 256):
		return invalid("the assertion needs a sub naming the workload")
	case !soleAudience(c["aud"], tokenEndpoint):
		return invalid("the assertion's aud must be the token endpoint, alone")
	case len(a.ID) < 16 || !printable(a.ID, 128):
		return invalid("the assertion needs a jti of 16 to 128 characters")
	case a.Capability == "":
		return invalid("the assertion must carry a capability")
	}
	var why string
	if a.IssuedAt, a.ExpiresAt, why = lifetime(c, now, MaxAssertionLifetime); why != "" {
		return invalid("the assertion " + why)
	}
	a.Claims = others(c, assertionClaims)
	return a, nil
}

// CapabilityKeyID is the device key id a capability names (kid), before
// its signature is checked.
func CapabilityKeyID(raw string) (string, *OAuthError) {
	parsed, err := jws.Parse(raw)
	kid := ""
	if err == nil {
		kid = jws.String(parsed.Header["kid"])
	}
	if !isUUID(kid) {
		return "", JWTBearerRefusal(ReasonCapabilityInvalid, "the capability must be a JWT whose kid is a device key id")
	}
	return strings.ToLower(kid), nil
}

// VerifyCapability verifies raw's ML-DSA-65 signature by key, the device key
// kid, and its claims at now: typ devicekey.CapabilityType, a user sub, a sole aud,
// cnf.jkt alone, a jti of 16-128 characters, authorization_details, and exp
// no further than MaxCapabilityLifetime ahead. Whose key it is, the binding,
// the operations' types and the replay are the caller's to check.
func VerifyCapability(raw, kid string, key *mldsa.PublicKey, now time.Time) (Capability, *OAuthError) {
	invalid := func(description string) (Capability, *OAuthError) {
		return Capability{}, JWTBearerRefusal(ReasonCapabilityInvalid, description)
	}
	parsed, err := jws.Parse(raw)
	if err != nil {
		return invalid("the capability must be a JWT")
	}
	if len(parsed.Header) != 3 || !strings.EqualFold(jws.String(parsed.Header["kid"]), kid) || jws.String(parsed.Header["typ"]) != devicekey.CapabilityType {
		return invalid("the capability header must be exactly alg ML-DSA-65, typ " + devicekey.CapabilityType + " and kid")
	}
	if parsed.VerifyMLDSA65(key) != nil {
		return invalid("the capability's signature is not its device key's")
	}
	c := parsed.Claims
	out := Capability{
		UserID: strings.ToLower(jws.String(c["sub"])), DeviceKeyID: kid, ID: jws.String(c["jti"]),
		AuthorizationDetails: append(json.RawMessage(nil), c["authorization_details"]...),
	}
	var aud []string
	if json.Unmarshal(c["aud"], &aud) != nil {
		aud = []string{jws.String(c["aud"])}
	}
	cnf, _ := jws.Object(c["cnf"])
	switch {
	case !isUUID(out.UserID):
		return invalid("the capability's sub must be a user id")
	case len(aud) != 1 || aud[0] == "":
		return invalid("the capability needs one aud, the resource")
	case len(cnf) != 1 || !jose.ValidThumbprint(jws.String(cnf[jose.JWKThumbprintMember])):
		return invalid("the capability's cnf must be the workload key's jkt alone")
	case len(out.ID) < 16 || !printable(out.ID, 128):
		return invalid("the capability needs a jti of 16 to 128 characters")
	case len(out.AuthorizationDetails) == 0:
		return invalid("the capability needs authorization_details")
	}
	out.Audience, out.JKT = aud[0], jws.String(cnf[jose.JWKThumbprintMember])
	var why string
	if out.IssuedAt, out.ExpiresAt, why = lifetime(c, now, devicekey.MaxCapabilityLifetime); why != "" {
		if why == whyExpired {
			return Capability{}, JWTBearerRefusal(ReasonCapabilityExpired, "the capability has expired")
		}
		return invalid("the capability " + why)
	}
	out.Claims = others(c, capabilityClaims)
	return out, nil
}

const whyExpired = "has expired"

// lifetime checks exp (required, at most max ahead), nbf and iat (optional,
// not in the future) at now, with AssertionSkew; why says what is wrong.
func lifetime(c map[string]json.RawMessage, now time.Time, max time.Duration) (iat, exp time.Time, why string) {
	exp, ok := numericDate(c["exp"], true)
	switch {
	case !ok:
		return iat, exp, "needs an exp"
	case !now.Before(exp.Add(AssertionSkew)):
		return iat, exp, whyExpired
	case exp.After(now.Add(max + AssertionSkew)):
		return iat, exp, "expires too far ahead"
	}
	for _, name := range []string{"nbf", "iat"} {
		at, ok := numericDate(c[name], false)
		switch {
		case !ok:
			return iat, exp, "has a malformed " + name
		case at.After(now.Add(AssertionSkew)):
			return iat, exp, "has " + name + " in the future"
		case name == "iat":
			iat = at
		}
	}
	return iat, exp, ""
}

// soleAudience is whether aud names only want: a string, or an array
// holding just it.
func soleAudience(aud json.RawMessage, want string) bool {
	if want == "" {
		return false
	}
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return one == want
	}
	var many []string
	return json.Unmarshal(aud, &many) == nil && len(many) == 1 && many[0] == want
}

// numericDate reads an integer NumericDate; an absent optional one is the
// zero time.
func numericDate(raw json.RawMessage, required bool) (time.Time, bool) {
	if raw == nil {
		return time.Time{}, !required
	}
	var n int64
	if json.Unmarshal(raw, &n) != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// others is c without the claims AuthKit defines; nil when nothing is left.
func others(c map[string]json.RawMessage, defined []string) map[string]json.RawMessage {
	var out map[string]json.RawMessage
	for name, value := range c {
		if slices.Contains(defined, name) {
			continue
		}
		if out == nil {
			out = map[string]json.RawMessage{}
		}
		out[name] = append(json.RawMessage(nil), value...)
	}
	return out
}

// printable is a non-empty printable string of at most max bytes without
// spaces.
func printable(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil && len(s) == 36
}

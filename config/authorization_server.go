package config

import "github.com/open-rails/authkit/iam"

// AuthorizationServerConfig declares the OAuth clients this deployment signs
// users in for and the resource servers it mints access tokens for. Clients
// and resources are configuration only: there is no dynamic registration.
// Every client is first-party: a signed-in user is never asked to consent.
type AuthorizationServerConfig struct {
	// Clients are the registered OAuth clients. None leaves the
	// authorization server off.
	Clients []OAuthClientConfig `yaml:"clients"`
	// Resources are the resource servers access tokens may be minted for
	// (RFC 8707 resource indicators).
	Resources []ResourceServerConfig `yaml:"resources"`
	// GroupClients is the policy for the OAuth clients groups register at
	// run time (personas declared with OAuthClients): third-party clients
	// whose users consent to each scope.
	GroupClients GroupClientsConfig `yaml:"group_clients"`

	// groupClients reports whether some persona registers group clients, so
	// the authorization server is on.
	groupClients bool
}

// GroupClientsConfig is what a group's OAuth client may ask of a user.
type GroupClientsConfig struct {
	// Scopes are the scopes a group client may request beyond OpenID's
	// (openid, email, phone, profile), each for one resource, with the
	// description the consent screen shows.
	Scopes []GroupClientScope `yaml:"scopes"`
	// PairwiseSubjects gives each user a different sub, and sid, at each
	// group's clients (OIDC Core §8.1, the group as the sector), so groups
	// cannot join their users: in ID tokens, userinfo, access tokens and
	// logout tokens. This deployment maps them back (Client.VerifyIDToken's
	// UserID, its resource server). Off, every client gets the user id.
	PairwiseSubjects bool `yaml:"pairwise_subjects"`
}

// GroupClientScope is one scope a group client may request.
type GroupClientScope struct {
	// Name is the scope; one of Resource's Scopes.
	Name string `yaml:"name"`
	// Resource is the resource server (ResourceServerConfig.ID) a token
	// carrying it is for.
	Resource string `yaml:"resource"`
	// Description says what consenting allows, on the consent screen.
	Description string `yaml:"description"`
}

// OAuthClientConfig registers one OAuth client.
type OAuthClientConfig struct {
	// TenantID is multi-tenant only: the account directory this client binds
	// to. Empty uses Config.DefaultTenantID; a client that reads native SCIM
	// accounts needs one of the two. Single-tenant every client binds to the
	// one tenant. The client identifier never grants authority.
	TenantID iam.TenantID `yaml:"tenant_id"`
	// ID is the client_id: 1-128 characters of letters, digits, '.', '_',
	// '-' and ':'.
	ID string `yaml:"id"`
	// Name is shown to the user while they sign in for it; empty uses ID.
	Name string `yaml:"name"`
	// SecretSHA256 makes the client confidential: the lowercase hex SHA-256
	// of its secret, which must be at least 32 random bytes. AuthKit never
	// holds the secret. Empty makes the client public (a browser or native
	// app, or a fleet of workloads using the jwt-bearer grant), which must
	// use DPoP and cannot use client credentials.
	SecretSHA256 string `yaml:"secret_sha256"`
	// RedirectURIs are the exact redirect_uri values the client may use:
	// absolute https URLs, or http on a loopback host, without a fragment.
	RedirectURIs []string `yaml:"redirect_uris"`
	// PostLogoutRedirectURIs are the exact post_logout_redirect_uri values
	// RP-initiated logout may return to; the same rules apply.
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	// GrantTypes are the grants the client may use. Empty allows
	// authorization_code.
	GrantTypes []OAuthGrantType `yaml:"grant_types"`
	// Resources are the resource identifiers (ResourceServerConfig.ID) the
	// client may request tokens for. A request names one with the resource
	// parameter; with none, the access token is good for userinfo only.
	Resources []string `yaml:"resources"`
	// Permissions are a client-credentials client's own grants, as grant
	// patterns: its tokens carry them within the resource's ceiling.
	Permissions []string `yaml:"permissions"`
	// Origins are browser origins ("https://admin.example.com") the client
	// calls the token endpoint from, besides its redirect URIs' origins: a
	// host frontend using token exchange.
	Origins []string `yaml:"origins"`
	// AuthorizationDetailsTypes are the RFC 9396 authorization_details types
	// a jwt-bearer client's capabilities may carry ("hub_operation"). The
	// host's grant authorizer (Deps.OAuthGrants) decides each grant, so
	// declaring any needs one.
	AuthorizationDetailsTypes []string `yaml:"authorization_details_types"`
	// Agreements are keys of Config.Agreements a user accepts, at their
	// current versions, before approving the client's sign-in: approval
	// answers agreement_required until they do.
	Agreements []string `yaml:"agreements"`
	// IDTokenSignedResponseAlg is the JWS alg of the client's ID and logout
	// tokens (OIDC Registration's id_token_signed_response_alg). Empty is
	// RS256 while a signing key has it, else the first signing key's. New
	// refuses one no signing key has.
	IDTokenSignedResponseAlg string `yaml:"id_token_signed_response_alg"`
}

// ResourceServerConfig registers one resource server: an API that accepts
// this deployment's RFC 9068 access tokens.
type ResourceServerConfig struct {
	// ID is the resource identifier, the access token's aud: an absolute URI
	// without a fragment, usually the API's base URL.
	ID string `yaml:"id"`
	// Scopes are the OAuth scopes the resource defines; a client may request
	// any of them for it.
	Scopes []string `yaml:"scopes"`
	// Permissions is the resource's permission ceiling, as grant patterns in
	// its own namespace ("merchant:*", "merchant:subscriptions:update"). An
	// access token for it carries, as permissions, the user's live grants on
	// the root group (what this deployment's roles assign them) intersected
	// with this ceiling, so the resource server authorizes from the token.
	// Empty mints tokens with no permissions.
	Permissions []string `yaml:"permissions"`
	// AccessTokenSigningAlg is the JWS alg of the access tokens minted for
	// it; empty is the first signing key's. New refuses one no signing key
	// has.
	AccessTokenSigningAlg string `yaml:"access_token_signing_alg"`
}

// OAuthGrantType is an OAuth 2.0 grant type a client may use.
type OAuthGrantType string

const (
	// GrantAuthorizationCode is the authorization code grant with PKCE.
	GrantAuthorizationCode OAuthGrantType = "authorization_code"
	// GrantRefreshToken issues rotating refresh tokens with the code grant.
	GrantRefreshToken OAuthGrantType = "refresh_token"
	// GrantTokenExchange is RFC 8693 token exchange: a frontend trades the
	// user's AuthKit access token for a resource's access token.
	GrantTokenExchange OAuthGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	// GrantClientCredentials is a confidential client acting for itself.
	GrantClientCredentials OAuthGrantType = "client_credentials"
	// GrantJWTBearer is the RFC 7523 JWT-bearer grant: a workload's key
	// signs an assertion carrying a capability one of the user's device keys
	// signed for it, and proves itself with DPoP.
	GrantJWTBearer OAuthGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

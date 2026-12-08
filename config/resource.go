package config

// ResourceConfig makes this deployment a resource server (RFC 9068): its
// Authenticator admits the access tokens (at+jwt) minted for ID by this
// deployment's authorization server and by its trusted issuers, the remote
// applications. The zero value admits none.
type ResourceConfig struct {
	// ID is the resource identifier (RFC 8707): an accepted access token's
	// aud must contain it. The API's base URL, https (http only on a
	// loopback host): its origin is the one a DPoP proof's htu names (RFC
	// 9449 §4.3). Deps.ResourceHosts admits more hosts.
	ID string `yaml:"id"`
	// Scopes are the resource's scopes and the permission ceiling each one
	// grants (RFC 6749 §3.3), as grant patterns: an access token's
	// permissions count only within the ceilings of the scopes it was
	// granted. A scope with no permissions grants none. Empty applies no
	// scope ceiling.
	Scopes map[string][]string `yaml:"scopes"`
}

// Enabled reports whether this deployment accepts access tokens as a
// resource server.
func (r ResourceConfig) Enabled() bool { return r.ID != "" }

package config

import "github.com/open-rails/authkit/iam"

// ProvisioningTarget is one SCIM 2.0 service provider (RFC 7643, RFC 7644)
// AuthKit pushes the accounts to: each target receives every account, or
// only those the host selects for it (Selected), and keeps it current. A
// change to what a SCIM User shows (email, username, display name, deletion,
// ban) is recorded in the change's transaction, which
// wakes a River job that sends the target its pending users' latest state in
// SCIM bulk requests; a failed push is retried, with backoff, when it is due.
// It needs Deps.Postgres and Start. A target removed from the list is
// forgotten, with its pending changes, when this issuer's River fleet starts.
type ProvisioningTarget struct {
	// TenantID is multi-tenant only: the tenant whose accounts this target
	// receives. Empty uses Config.DefaultTenantID; a multi-tenant deployment
	// without one must set it. Single-tenant every target receives the one
	// tenant's accounts.
	TenantID iam.TenantID `yaml:"tenant_id"`
	// Name identifies the target in its status and logs: 1-64 lowercase
	// letters, digits, '-' and '_'. Renaming a target makes a new one,
	// which gets a full initial sync.
	Name string `yaml:"name"`
	// URL is the SCIM base URL, beneath which /Users and /Bulk are served
	// ("https://auth.partner.example/directory/scim/v2"). Empty is an
	// in-process service provider: Deps.SCIMHandlers[Name].
	URL string `yaml:"url"`
	// BearerToken is a static credential sent as Authorization: Bearer.
	BearerToken string `yaml:"bearer_token"`
	// ClientID and ClientSecret get the access token with the OAuth 2.0
	// client-credentials grant (RFC 6749 §4.4) instead, for URL as the
	// resource (RFC 8707): the token endpoint and scopes come from URL's
	// protected-resource metadata (RFC 9728) and its authorization server's
	// metadata (RFC 8414).
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	// Selected sends only the accounts the host selects for the target
	// (Client.ProvisionUsers), such as the people a billing service bills;
	// false sends every account. It is fixed under the target's name:
	// changing it refuses New until the target is renamed, and the renamed
	// target's old name is forgotten without a DELETE, so the accounts it
	// pushed stay at the receiver until its operator removes them.
	Selected bool `yaml:"selected"`

	// invalid disables a misconfigured target: it stays registered, so its
	// pending changes wait for a fixed configuration.
	invalid error
}

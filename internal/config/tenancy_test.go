package config

import (
	"strings"
	"testing"

	"github.com/open-rails/authkit/iam"
)

func tenancyConfig(tenancy Tenancy) Config {
	return Config{Tenancy: tenancy, Issuer: "https://auth.example.com"}
}

// AK-J02-C08 to C11 prove DefaultTenantID single-tenant only; the per-object
// tenant IDs and an unknown Tenancy are refused here.
func TestSingleTenantNamesNoTenant(t *testing.T) {
	id := iam.NewTenantID()
	for name, edit := range map[string]func(*Config){
		"AuthorizationServer.Clients[0].TenantID": func(c *Config) { c.AuthorizationServer.Clients = []OAuthClientConfig{{ID: "scim", TenantID: id}} },
		"Provisioning[0].TenantID":                func(c *Config) { c.Provisioning = []ProvisioningTarget{{Name: "billing", TenantID: id}} },
	} {
		single := tenancyConfig(TenancySingle)
		edit(&single)
		if _, _, err := Normalize(single, Deps{}); err == nil || !strings.Contains(err.Error(), name+" is multi-tenant only") {
			t.Fatalf("single-tenant %s = %v, want refused", name, err)
		}
	}
	if _, _, err := Normalize(tenancyConfig(Tenancy(7)), Deps{}); err == nil || !strings.Contains(err.Error(), "invalid Tenancy") {
		t.Fatalf("Normalize = %v, want an unknown Tenancy refused", err)
	}
}

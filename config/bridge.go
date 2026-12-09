package config

import (
	"github.com/open-rails/authkit/internal/configbridge"
	"github.com/open-rails/authkit/internal/rbac"
)

func init() {
	configbridge.GetTuning = func(cfg any) configbridge.Tuning {
		return cfg.(*Config).tuning
	}
	configbridge.SetTuning = func(cfg any, t configbridge.Tuning) {
		cfg.(*Config).tuning = t
	}
	configbridge.GetGroupClients = func(authz any) bool {
		return authz.(*AuthorizationServerConfig).groupClients
	}
	configbridge.SetGroupClients = func(authz any, enabled bool) {
		authz.(*AuthorizationServerConfig).groupClients = enabled
	}
	configbridge.GetTargetInvalid = func(target any) error {
		return target.(*ProvisioningTarget).invalid
	}
	configbridge.SetTargetInvalid = func(target any, err error) {
		target.(*ProvisioningTarget).invalid = err
	}
	configbridge.CompileRoles = func(roles any) (*rbac.Schema, error) {
		return compileRoles(roles.(*Roles))
	}
	configbridge.RolesOAuthClients = func(roles any) bool {
		return roles.(*Roles).oauthClients()
	}
}

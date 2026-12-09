package config

import (
	"github.com/open-rails/authkit/internal/configbridge"
	"github.com/open-rails/authkit/internal/rbac"
)

// CompileRoles checks the declared model and compiles it, once, into the
// schema the engine authorizes against; nil is root-only.
func CompileRoles(r *Roles) (*rbac.Schema, error) {
	if r == nil {
		return rbac.Default(), nil
	}
	return configbridge.CompileRoles(r)
}

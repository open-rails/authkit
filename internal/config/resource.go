package config

import (
	"fmt"
	"net/url"
	"strings"
)

// ResourceOrigin is where clients reach the resource: its ID's origin.
func ResourceOrigin(r ResourceConfig) string {
	u, _ := url.Parse(r.ID)
	return u.Scheme + "://" + u.Host
}

func normalizeResource(r *ResourceConfig) error {
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" {
		if len(r.Scopes) > 0 {
			return fmt.Errorf("authkit: Resource has Scopes but no ID")
		}
		return nil
	}
	if err := validResourceID(r.ID); err != nil {
		return fmt.Errorf("authkit: Resource.ID: %w", err)
	}
	if u, _ := url.Parse(r.ID); u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return fmt.Errorf("authkit: Resource.ID %q must be an https URL (http only on a loopback host) without user info or query", r.ID)
	}
	scopes := make(map[string][]string, len(r.Scopes))
	for name, perms := range r.Scopes {
		name = strings.TrimSpace(name)
		if !scopePattern.MatchString(name) || OIDCScope(name) {
			return fmt.Errorf("authkit: Resource.Scopes: invalid scope %q", name)
		}
		normalized, err := normalizeResourcePermissions(perms, true)
		if err != nil {
			return fmt.Errorf("authkit: Resource.Scopes[%q]: %w", name, err)
		}
		scopes[name] = normalized
	}
	r.Scopes = scopes
	return nil
}

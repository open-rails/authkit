package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/open-rails/authkit/internal/configbridge"
)

// TargetInvalid is why Normalize disabled t; nil when t is usable.
func TargetInvalid(t ProvisioningTarget) error { return configbridge.GetTargetInvalid(&t) }

var provisioningTargetName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// normalizeProvisioning refuses targets without Deps.Postgres. A target with an
// invalid name is dropped; any other misconfigured one is disabled, keeping its
// pending changes, and a name declared twice disables both.
func normalizeProvisioning(targets []ProvisioningTarget, d Deps, degrade func(error)) ([]ProvisioningTarget, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	if d.Postgres == nil {
		return nil, errors.New("authkit: Provisioning needs Deps.Postgres")
	}
	out := make([]ProvisioningTarget, 0, len(targets))
	for i, t := range targets {
		t.Name = strings.TrimSpace(t.Name)
		if !provisioningTargetName.MatchString(t.Name) {
			degrade(fmt.Errorf("authkit: Provisioning[%d]: invalid name %q (want 1-64 of a-z, 0-9, '-', '_'); it is ignored", i, t.Name))
			continue
		}
		if j := slices.IndexFunc(out, func(o ProvisioningTarget) bool { return o.Name == t.Name }); j >= 0 {
			existing := configbridge.GetTargetInvalid(&out[j])
			if existing == nil || !errors.Is(existing, errDeclaredTwice) {
				err := fmt.Errorf("authkit: Provisioning target %q: %w", t.Name, errDeclaredTwice)
				configbridge.SetTargetInvalid(&out[j], err)
				degrade(err)
			}
			continue
		}
		if configbridge.GetTargetInvalid(&t) == nil {
			if err := validProvisioningTarget(&t, d.SCIMHandlers[t.Name] != nil); err != nil {
				wrapped := fmt.Errorf("authkit: Provisioning[%d] (%s): %w; its changes wait until it is fixed", i, t.Name, err)
				configbridge.SetTargetInvalid(&t, wrapped)
				degrade(wrapped)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

var errDeclaredTwice = errors.New("declared twice; its changes wait until it is declared once")

func validProvisioningTarget(t *ProvisioningTarget, inProcess bool) error {
	t.URL = strings.TrimSuffix(strings.TrimSpace(t.URL), "/")
	switch {
	case (t.URL == "") != inProcess:
		return errors.New("set exactly one of URL and Deps.SCIMHandlers[Name]")
	case t.URL != "" && !provisioningURL(t.URL):
		return fmt.Errorf("URL %q must be an absolute https URL (http only on a loopback host) without user info or fragment", t.URL)
	}
	t.ClientID = strings.TrimSpace(t.ClientID)
	switch {
	case (t.ClientID == "") != (t.ClientSecret == ""):
		return errors.New("set both ClientID and ClientSecret, or neither")
	case t.BearerToken != "" && t.ClientID != "":
		return errors.New("set at most one of BearerToken and ClientID")
	case t.ClientID != "" && t.URL == "":
		return errors.New("ClientID needs URL: its metadata names the token endpoint")
	}
	return nil
}

func provisioningURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && loopbackHost(u.Hostname()))
}

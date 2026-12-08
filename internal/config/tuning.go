package config

import (
	"errors"
	"maps"
	"time"

	"github.com/open-rails/authkit/internal/configbridge"
	"github.com/open-rails/authkit/internal/ratelimit"
)

// Tuning is AuthKit's fixed limits and intervals. Every host runs with the
// defaults; only tests change them: AuthKit's own through Tune, a host's
// through authtest.LiftLimits.
type Tuning = configbridge.Tuning

// Defaults of Tuning.
const (
	DefaultAccountsPerDevice    = 5
	DefaultAccountsPerAddress   = 20
	DefaultNewDevicesPerAccount = 10
	DefaultSessionMaxPerUser    = 3
)

// Tune changes c's tuning: tests only.
func Tune(c *Config, fn func(*Tuning)) {
	t := configbridge.GetTuning(c)
	t.RateLimits = maps.Clone(t.RateLimits)
	if t.RateLimits == nil {
		t.RateLimits = map[string]RateLimit{}
	}
	fn(&t)
	configbridge.SetTuning(c, t)
}

// LiftLimits lifts every limit a test would trip: the rate limits, the
// sign-in limits and the session cap, and admits private-network JWKS.
func LiftLimits(c *Config) {
	Tune(c, func(t *Tuning) {
		t.NoRateLimits = true
		t.AccountsPerDevice, t.AccountsPerAddress, t.NewDevicesPerAccount = -1, -1, -1
		t.SessionMaxPerUser = -1
		t.PrivateNetworkJWKS = true
	})
}

// Tuned is a normalized c's tuning.
func Tuned(c Config) Tuning { return configbridge.GetTuning(&c) }

func normalizeTuning(c *Config) error {
	t := configbridge.GetTuning(c)
	for _, f := range []struct {
		value *int
		def   int
	}{
		{&t.AccountsPerDevice, DefaultAccountsPerDevice},
		{&t.AccountsPerAddress, DefaultAccountsPerAddress},
		{&t.NewDevicesPerAccount, DefaultNewDevicesPerAccount},
		{&t.SessionMaxPerUser, DefaultSessionMaxPerUser},
	} {
		if *f.value == 0 {
			*f.value = f.def
		}
	}
	t.PrivateNetworkJWKS = t.PrivateNetworkJWKS || LoopbackURL(c.Issuer)
	if t.SenderHealthInterval <= 0 {
		t.SenderHealthInterval = 5 * time.Minute
	}
	if t.SenderHealthRecheck <= 0 {
		t.SenderHealthRecheck = 30 * time.Second
	}
	t.SenderHealthRecheck = min(t.SenderHealthRecheck, t.SenderHealthInterval)
	if t.VerificationSendTimeout <= 0 {
		t.VerificationSendTimeout = 15 * time.Second
	}
	if t.ListenerCheck <= 0 {
		t.ListenerCheck = 30 * time.Second
	}
	if t.EventRetention == 0 {
		t.EventRetention = 90 * 24 * time.Hour
	}
	if t.EventRetention < time.Second {
		return errors.New("authkit: EventRetention must be at least one second")
	}
	if t.SessionEventRetention == 0 {
		t.SessionEventRetention = 365 * 24 * time.Hour
	}
	if err := ratelimit.ValidateLimits(t.RateLimits); err != nil {
		return err
	}
	configbridge.SetTuning(c, t)
	return nil
}

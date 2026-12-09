// Package configbridge shares unexported state between the public config
// package and internal/config without exposing internal types in config's
// exported API. Package config registers its accessors at init time.
package configbridge

import (
	"time"

	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/internal/rbac"
)

// Tuning is AuthKit's fixed limits and intervals. Every host runs with the
// defaults; only tests change them: AuthKit's own through Tune, a host's
// through authtest.LiftLimits.
type Tuning struct {
	// RateLimits overlays bucket limits onto the HTTP surface's defaults,
	// or with NoRateLimits onto none.
	RateLimits   map[string]ratelimit.Limit
	NoRateLimits bool
	// AccountsPerDevice, AccountsPerAddress and NewDevicesPerAccount cap
	// sign-ins over a rolling 24 hours (5, 20 and 10); negative is off.
	AccountsPerDevice, AccountsPerAddress, NewDevicesPerAccount int
	// SessionMaxPerUser caps a user's refresh sessions, evicting the oldest
	// (3); negative is unlimited.
	SessionMaxPerUser int
	// PrivateNetworkJWKS admits http and private or loopback JWKS and
	// metadata URLs. Always on for a loopback issuer.
	PrivateNetworkJWKS bool
	// SenderHealthInterval is how often Start re-runs the senders'
	// CheckHealth (5 minutes); SenderHealthRecheck how soon after a failed
	// check or send (30 seconds, never longer than the interval).
	SenderHealthInterval, SenderHealthRecheck time.Duration
	// VerificationSendTimeout bounds one in-line email or SMS send (15s).
	VerificationSendTimeout time.Duration
	// EventRetention keeps committed account and group events (90 days).
	EventRetention time.Duration
	// SessionEventRetention keeps session-event history, personal data
	// (365 days); negative keeps it forever.
	SessionEventRetention time.Duration
	// ListenerCheck is how often the provisioning listener pings its
	// connection and catches up from the durable changes (30s).
	ListenerCheck time.Duration
}

// Accessors registered by package config's init.
var (
	GetTuning         func(cfg any) Tuning
	SetTuning         func(cfg any, t Tuning)
	GetGroupClients   func(authz any) bool
	SetGroupClients   func(authz any, enabled bool)
	GetTargetInvalid  func(target any) error
	SetTargetInvalid  func(target any, err error)
	CompileRoles      func(roles any) (*rbac.Schema, error)
	RolesOAuthClients func(roles any) bool
)

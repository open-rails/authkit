package httpapi

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/dpop"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/ratelimit"

	memorylimiter "github.com/open-rails/authkit/internal/ratelimit/memory"
	redislimiter "github.com/open-rails/authkit/internal/ratelimit/redis"
)

// Close stops the background work New started: the in-process limiter sweep.
// The engine and Redis client are borrowed and remain owned by the host.
// Idempotent; safe on a nil Service.
func (s *Service) Close() {
	if s == nil {
		return
	}
	for _, stop := range s.closers {
		stop()
	}
	s.closers = nil
}

// DefaultRateLimits returns AuthKit's built-in per-endpoint rate limits, per
// client IP: every route has a bucket, and "default" applies to any bucket
// not listed.
func DefaultRateLimits() map[string]ratelimit.Limit { return ratelimit.DefaultLimits() }

// New assembles the HTTP layer over the engine, which also authenticates its
// requests, from the normalized configuration. authkit.New is the only
// production caller.
func New(client *engine.Engine, cfg config.Config, deps config.Deps) (*Service, error) {
	if client == nil || cfg.HTTP == nil {
		return nil, errors.New("authkit: httpapi.New requires an engine backend and Config.HTTP")
	}
	h := *cfg.HTTP
	s := &Service{
		log:         deps.Logger,
		svc:         client,
		cfg:         cfg,
		http:        h,
		surface:     config.HTTPSurface(cfg.Issuer),
		clientIP:    DefaultClientIP(), // DirectPeerIP
		wrap:        deps.Wrap,
		replays:     dpop.NewReplays(deps.Redis, deps.Replays, deps.Logger),
		nonces:      dpop.NewStoredNonces(deps.Redis, deps.Logger),
		emailSender:  deps.Email != nil,
		smsSender:    deps.SMS != nil,
		captcha:      deps.Captcha,
		loginCaptcha: firstNonNilCaptcha(deps.LoginCaptcha, deps.Captcha),

		requestClient: deps.RequestClient,
	}
	// Normalize admitted exactly one client-IP posture.
	s.trustedProxies, _ = config.ParseCIDRs("trusted proxy", h.TrustedProxies)
	s.cloudflareProxies, _ = config.ParseCIDRs("Cloudflare proxy", h.CloudflareProxies)
	switch {
	case deps.ClientIP != nil:
		s.clientIP = deps.ClientIP
	case len(s.trustedProxies) > 0 || len(s.cloudflareProxies) > 0:
		s.clientIP = ClientIPFromForwardedHeaders(s.trustedProxies, s.cloudflareProxies, s.log)
	}

	s.providers = providerRegistry(deps.Providers)

	tuning := config.Tuned(cfg)
	limits := DefaultRateLimits()
	if tuning.NoRateLimits {
		for bucket := range limits {
			limits[bucket] = ratelimit.Limit{Limit: math.MaxInt32, Window: time.Hour}
		}
	}
	for bucket, lim := range tuning.RateLimits {
		if _, ok := limits[bucket]; !ok {
			return nil, fmt.Errorf("authkit: RateLimits names unknown bucket %q", bucket)
		}
		limits[bucket] = lim
	}
	var rl interface {
		ratelimit.Limiter
		StartCleanup(context.Context, time.Duration)
	}
	var err error
	if deps.Redis != nil {
		rl, err = redislimiter.New(deps.Redis, limits, config.RedisKeyPrefix(cfg.Issuer)+"ratelimit:", s.log)
	} else {
		rl, err = memorylimiter.New(limits)
		s.log.Warn("authkit: Redis not configured; rate limits are per-process, so each replica counts separately")
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	rl.StartCleanup(ctx, time.Minute)
	s.closers = append(s.closers, cancel)
	s.rl = rl
	return s, nil
}

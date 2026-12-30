package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/tenancy"
	"github.com/open-rails/authkit/verify"
)

// APIRoutes returns this Service's JSON API routes: the catalog's API routes
// its configuration mounts, in the given groups (all when none), each wrapped
// in its gate, rate limit and language middleware.
func (s *Service) APIRoutes(groups ...iam.RouteGroup) []RouteSpec {
	return s.routes(SurfaceAPI, groups, func(route RouteSpec, h http.Handler) http.Handler {
		if route.Auth != iam.AuthPermission {
			h = s.rejectPersonalToken(h)
		}
		personalAccount := route.Group == iam.RouteAccount && route.Path != "/me/permissions" && route.Path != "/me/groups" || route.Group == iam.RoutePersonalAccessTokens
		if route.Auth != iam.AuthPublic && (personalAccount || route.Group == iam.RouteDeviceKeys || route.Group == iam.RouteAuth) {
			h = s.requireTenantAccount(h, route.Auth == iam.AuthOptional)
		}
		if route.StepUp {
			h = s.requireRecentSignIn(h)
		}
		return s.rateLimitedRoute(route.Bucket, s.authenticate(route.Auth, h))
	})
}

// Identity alone never grants a personal token access to account/session
// endpoints. Only routes with an explicit permission gate admit this kind.
func (s *Service) rejectPersonalToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if claims, err := callerClaims(r); err == nil && claims.Kind == verify.TokenPersonalAccessToken {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Personal endpoints never reinterpret a global operator as a member of the
// selected tenant. Administration routes instead evaluate target permissions.
func (s *Service) requireTenantAccount(next http.Handler, allowAnonymous bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := verify.ClaimsFromContext(r.Context())
		// Optional verification accepts a delivered signup proof before an
		// account/session exists. A supplied verified identity is still bound
		// to its own directory by the checks below.
		if !ok && allowAnonymous {
			next.ServeHTTP(w, r)
			return
		}
		if !ok || !claims.IsUser() {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		group, err := s.svc.AccountScope(r.Context())
		if errors.Is(err, iam.ErrTenantRequired) && claims.TenantID != "" {
			// A central, unbound personal endpoint may recover only the
			// signed source owner. This never chooses an administrative target.
			id, parseErr := iam.ParseTenantID(claims.TenantID)
			if parseErr != nil {
				s.fail(w, errmodel.CodeForbidden)
				return
			}
			ctx := tenancy.With(r.Context(), id)
			user, lookupErr := s.svc.User(ctx, iam.UserByID(claims.UserID))
			if lookupErr != nil && !errors.Is(lookupErr, iam.ErrUserNotFound) {
				s.writeError(w, lookupErr)
				return
			}
			if lookupErr != nil || user.Ban != nil {
				s.fail(w, errmodel.CodeForbidden)
				return
			}
			r = r.WithContext(ctx)
			group, err = s.svc.AccountScope(ctx)
		}
		if err != nil {
			s.writeError(w, err)
			return
		}
		owner := claims.TenantID
		if owner == "" {
			owner = s.cfg.DefaultTenantID.String()
		}
		if owner == "" || owner != group.ID() {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// OAuthRoutes returns the authorization server's protocol routes,
// prefix-neutral: issuer-relative paths beneath the base path.
func (s *Service) OAuthRoutes(groups ...iam.RouteGroup) []RouteSpec {
	return s.routes(SurfaceOAuth, groups, func(route RouteSpec, h http.Handler) http.Handler {
		return s.rateLimitedRoute(route.Bucket, h)
	})
}

// SCIMRoutes returns the SCIM service provider's routes, prefix-neutral.
func (s *Service) SCIMRoutes(groups ...iam.RouteGroup) []RouteSpec {
	return s.routes(SurfaceSCIM, groups, func(route RouteSpec, h http.Handler) http.Handler {
		return s.rateLimitedRoute(route.Bucket, h)
	})
}

// OIDCBrowserRoutes returns the browser OIDC routes, prefix-neutral.
func (s *Service) OIDCBrowserRoutes(groups ...iam.RouteGroup) []RouteSpec {
	return s.routes(SurfaceOIDC, groups, func(route RouteSpec, h http.Handler) http.Handler {
		return s.rateLimitedRoute(route.Bucket, h)
	})
}

func (s *Service) routes(surface Surface, groups []iam.RouteGroup, wrap func(RouteSpec, http.Handler) http.Handler) []RouteSpec {
	if s == nil || s.svc == nil {
		return nil
	}
	selected := routeGroupSet(groups)
	var out []RouteSpec
	for _, route := range Catalog() {
		if route.Surface != surface || !selected(route.Group) || !s.mounts(route.MountedWhen) {
			continue
		}
		h := cacheControl(route.CacheControl, route.serve(s))
		// A root permission is checked here; a group route checks its own
		// (GroupHandler), since it first resolves the group.
		if route.Auth == iam.AuthPermission && strings.HasPrefix(route.Perm, iam.RootPersona().String()+":") {
			h = s.requirePermission(iam.RootGroup(), ident.Perm(route.Perm), h)
		}
		if surface == SurfaceAPI && route.signsIn() && route.Group != iam.RouteDeviceKeys {
			h = requireSignInKey(s, h)
		}
		if route.signsIn() && s.countsDevices() {
			h = s.withSignInDevice(h)
		}
		route.Handler = s.languageMiddleware(s.withClientAddress(wrap(route, h)))
		out = append(out, route)
	}
	return out
}

// noStore makes no-store every answer's default Cache-Control: tokens,
// secrets and account data never sit in a cache.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// cacheControl sets a route's own policy (RouteSpec.CacheControl) just
// before its handler, so its refusals keep no-store.
func cacheControl(policy string, next http.Handler) http.Handler {
	if policy == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", policy)
		next.ServeHTTP(w, r)
	})
}

// mounts reports whether this Service's configuration mounts routes that need f.
func (s *Service) mounts(f Feature) bool {
	cfg := s.cfg
	switch f {
	case Always:
		return true
	case FeaturePasskeys:
		return s.svc.PasskeysEnabled()
	case FeatureRegistration:
		return cfg.Registration != iam.RegistrationModeClosed
	case FeatureTwoFactor:
		return s.svc.TwoFactorEnabled()
	case FeatureSolana:
		return cfg.SolanaNetwork != ""
	case FeatureOIDC:
		return len(s.providers) > 0
	case FeatureNewDevices:
		return config.Tuned(cfg).NewDevicesPerAccount > 0 || s.smsSender
	case FeatureAuthorizationServer:
		return config.AuthorizationServerEnabled(cfg.AuthorizationServer)
	case FeatureTokenEndpoint:
		return config.AuthorizationServerEnabled(cfg.AuthorizationServer) || cfg.Resource.Enabled()
	case FeatureOAuthClients:
		return config.GroupClientsEnabled(cfg.AuthorizationServer)
	case FeatureGroups, FeatureAPIKeys, FeatureCustomRoles, FeatureRemoteApplications:
		schema := s.svc.PermissionGroupSchema()
		for _, name := range schema.Personas() {
			p, _ := schema.Persona(name)
			if f == FeatureGroups && name != iam.RootPersona() || f == FeatureAPIKeys && p.APIKeys || f == FeatureCustomRoles && p.CustomRoles ||
				f == FeatureRemoteApplications && p.RemoteApplications {
				return true
			}
		}
	}
	return false
}

func isOIDCPath(path string) bool {
	return strings.HasPrefix(path, "/oidc/")
}

// authenticate applies a route's declared tier (#412), so the catalog entry
// is the gate that runs: AuthSession adds the session check to Required, and
// AuthPermission's own check (requirePermission, GroupHandler) runs the same
// check through the identity's session binding.
func (s *Service) authenticate(tier iam.RouteAuthTier, h http.Handler) http.Handler {
	h = s.notGroupBound(h)
	switch tier {
	case iam.AuthOptional:
		return verify.Optional(s.svc)(s.withVerifiedDPoPKey(h))
	case iam.AuthRequired, iam.AuthPermission:
		return verify.Required(s.svc)(s.withVerifiedDPoPKey(h))
	case iam.AuthSession:
		return verify.Required(s.svc)(s.withVerifiedDPoPKey(s.requireSession(h)))
	}
	return h
}

// withVerifiedDPoPKey records the DPoP key thumbprint only from claims that
// VerifyRequest has already cryptographically verified alongside their DPoP
// proof. Unverified Authorization headers are never trusted.
func (s *Service) withVerifiedDPoPKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cl, ok := verify.ClaimsFromContext(r.Context()); ok && cl.JWKThumbprint != "" {
			r = r.WithContext(authflow.WithDPoPKey(r.Context(), cl.JWKThumbprint))
		}
		next.ServeHTTP(w, r)
	})
}

// notGroupBound refuses a user's token bound to a group (a host's
// group-bound mint): it is for a library's routes, never AuthKit's own API.
func (s *Service) notGroupBound(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cl, err := callerClaims(r); err == nil && cl.Kind == verify.TokenUser && cl.Group != nil {
			s.writeError(w, errmodel.E(errmodel.CodeForbidden))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireRecentSignIn is RouteSpec.StepUp: the caller signed in recently
// (CheckRecentSignIn, MFA-fresh when enrolled), else step_up_required with how
// to step up. It runs after the route's tier.
func (s *Service) requireRecentSignIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := callerClaims(r)
		if err == nil {
			err = s.svc.CheckRecentSignIn(r.Context(), claims)
		}
		if err != nil {
			s.writeError(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitedRoute applies the route's per-IP bucket in front of next (#328):
// the registry, not each handler, owns the entry check.
func (s *Service) rateLimitedRoute(bucket string, next http.Handler) http.Handler {
	if bucket == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := bucket + ":ip:" + s.addressKey(r)
		spent, limited := s.spend(w, r, bucket, key)
		if limited {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), spentKey{}, func() {
			s.rl.Refund(r.Context(), bucket, key, spent)
		})))
	})
}

type spentKey struct{}

// refundRoute gives back what the route's bucket spent on r: input refused
// before anything was looked up or sent must not start the bucket's cooldown.
func refundRoute(r *http.Request) {
	if refund, ok := r.Context().Value(spentKey{}).(func()); ok {
		refund()
	}
}

// mfaEnrollmentExemptPaths returns the distinct Path values of the routes tagged
// MFAEnrollmentExempt — the authoritative 2FA enroll/challenge/verify surface a
// forced-enrollment-gated request must still reach (#243). NewMount anchors these
// at its prefix and registers them with the engine's AddMFAEnrollmentExemptRoutes, so the gate's
// allowlist is derived from the route registry rather than a hand-maintained list.
func mfaEnrollmentExemptPaths(specs []RouteSpec) []string {
	seen := make(map[string]bool, len(specs))
	out := make([]string, 0, len(specs))
	for _, spec := range specs {
		if !spec.MFAEnrollmentExempt || seen[spec.Path] {
			continue
		}
		seen[spec.Path] = true
		out = append(out, spec.Path)
	}
	return out
}

func routeGroupSet(groups []iam.RouteGroup) func(iam.RouteGroup) bool {
	if groups == nil {
		groups = iam.DefaultRouteGroups()
	}
	set := make(map[iam.RouteGroup]struct{}, len(groups))
	for _, group := range groups {
		set[group] = struct{}{}
	}
	return func(group iam.RouteGroup) bool {
		_, ok := set[group]
		return ok
	}
}

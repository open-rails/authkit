package httpapi

// ak#271: deliver the rotating refresh token as an HttpOnly cookie instead of
// a JSON body field, so an injected script cannot read the durable credential.
//
// Always on: a refresh token never travels in a JSON body. The
// mount-resolved request policy selects exactly one transport; there is no
// mixed-mode fallback.
//
// What this does NOT fix: script running in a live tab can still CALL the
// refresh route and mint access tokens. The cookie removes theft-and-replay
// from elsewhere, not abuse from inside the victim's own tab.

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
)

// refreshCookiePolicy marks a mount that opted into the refresh cookie. It
// lives in the request context rather than on the Service so one Service
// mounted twice with different options cannot cross-contaminate.
type refreshCookiePolicy struct{}

func (s *Service) refreshCookie(r *http.Request) CookieVariant {
	return s.refreshCookieVariant(r, s.cookieSecure(r))
}

func (s *Service) refreshCookieVariant(r *http.Request, secure bool) CookieVariant {
	v := CurrentCookie(CookieRefresh, secure)
	tenant := s.cfg.DefaultTenantID
	if group, err := s.svc.AccountScope(r.Context()); err == nil {
		if id, err := iam.ParseTenantID(group.ID()); err == nil {
			tenant = id
		}
	}
	v.Name = TenantRefreshCookieName(s.cfg.Issuer, tenant, "", secure)
	return v
}

func (s *Service) expireRefreshVariants(w http.ResponseWriter, r *http.Request, keep *CookieVariant) {
	secure := s.cookieSecure(r)
	for _, mode := range []bool{secure, !secure} {
		v := s.refreshCookieVariant(r, mode)
		if keep != nil && keep.Name == v.Name {
			continue
		}
		if keep != nil {
			if _, err := r.Cookie(v.Name); err != nil {
				continue
			}
		}
		http.SetCookie(w, v.expired(v.Name, secure))
	}
}

func variantName(v CookieVariant) string { return v.Name }

type refreshCookieCtxKey struct{}

// withRefreshCookiePolicy is applied by NewMount when the host opts in.
func withRefreshCookiePolicy(next http.Handler, policy refreshCookiePolicy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), refreshCookieCtxKey{}, policy)))
	})
}

func refreshCookieEnabled(r *http.Request) (refreshCookiePolicy, bool) {
	if r == nil {
		return refreshCookiePolicy{}, false
	}
	p, ok := r.Context().Value(refreshCookieCtxKey{}).(refreshCookiePolicy)
	return p, ok
}

// setRefreshCookie writes the rotating refresh token to the browser.
//
// SameSite=Lax, never Strict. The OIDC tail is a cross-site top-level GET from
// the IdP into /{provider}/callback and then a redirect on to the SPA; Strict
// withholds the cookie for navigations begun cross-site, so the landing page's
// first refresh fails. Emailed verification/magic links land the same way. Lax
// still blocks the cross-site POST that a CSRF against the refresh route would
// need. AuthKit's own OAuth state cookie already documents the same constraint
// — two auth cookies on one flow with different SameSite is a trap.
//
// Secure follows the deployment (cookieSecure): plain-http local dev would
// otherwise never receive the cookie at all, and there the cookie drops the
// __Host- prefix. Path=/ is what __Host- requires; the cookie is HttpOnly and
// only POST /token reads it.
//
// The other scheme's variant the browser still sends is expired alongside.
func (s *Service) setRefreshCookie(w http.ResponseWriter, r *http.Request, value string) {
	if _, ok := refreshCookieEnabled(r); !ok || strings.TrimSpace(value) == "" {
		return
	}
	current := s.refreshCookie(r)
	s.expireRefreshVariants(w, r, &current)
	c := &http.Cookie{
		Name:     current.Name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	}
	// The session's lifetime mirrors onto the jar.
	c.MaxAge = int(config.SessionTTL.Seconds())
	http.SetCookie(w, c)
	s.setSessionHintCookie(w, r)
	s.setActiveTenantCookie(w, r)
}

// setSessionHintCookie writes a non-HttpOnly presence indicator alongside the
// HttpOnly refresh cookie so same-origin browser clients can skip anonymous
// cold-boot POST /token probes when no session exists. It carries no secret.
func (s *Service) setSessionHintCookie(w http.ResponseWriter, r *http.Request) {
	secure := s.cookieSecure(r)
	current := CurrentCookie(CookieSessionHint, secure)
	expireCookieVariants(w, r, CookieSessionHint, &current, secure, variantName, true)
	http.SetCookie(w, &http.Cookie{
		Name:     current.Name,
		Value:    "1",
		Path:     current.Path,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(config.SessionTTL.Seconds()),
	})
}

func (s *Service) clearSessionHintCookie(w http.ResponseWriter, r *http.Request) {
	secure := s.cookieSecure(r)
	expireCookieVariants(w, r, CookieSessionHint, nil, secure, variantName, false)
}

func (s *Service) clearPresentSessionHintCookie(w http.ResponseWriter, r *http.Request) {
	if _, ok := refreshCookieEnabled(r); !ok {
		return
	}
	secure := s.cookieSecure(r)
	expireCookieVariants(w, r, CookieSessionHint, nil, secure, variantName, true)
}

// clearRefreshCookie expires every refresh cookie variant.
//
// Separate function on purpose, with no caller-supplied MaxAge: net/http omits
// the attribute entirely for MaxAge == 0, which yields a *session* cookie — a
// shared (value, maxAge) helper produces a "clear" that does not clear. Only
// MaxAge < 0 serializes Max-Age=0. Every other attribute must match the setter
// or the browser keeps the original cookie alongside the tombstone.
func (s *Service) clearRefreshCookie(w http.ResponseWriter, r *http.Request) {
	if _, ok := refreshCookieEnabled(r); !ok {
		return
	}
	s.expireRefreshVariants(w, r, nil)
	s.clearSessionHintCookie(w, r)
}

// noRefreshCookie: a cookie mount's request carries no body token and no
// refresh cookie of this issuer and tenant, of either scheme.
func (s *Service) noRefreshCookie(r *http.Request, body string) bool {
	if _, cookies := refreshCookieEnabled(r); !cookies || strings.TrimSpace(body) != "" {
		return false
	}
	for _, c := range r.Cookies() {
		if c.Name == s.refreshCookieVariant(r, false).Name || c.Name == s.refreshCookieVariant(r, true).Name {
			return false
		}
	}
	return true
}

// refreshTokenFromRequest follows the mount's declared transport. Cookie mounts
// reject body tokens and same-path duplicate cookies and read the current
// variant of either scheme; native mounts require a body token.
func (s *Service) refreshTokenFromRequest(r *http.Request, body string) (string, bool) {
	body = strings.TrimSpace(body)
	if _, cookies := refreshCookieEnabled(r); !cookies {
		return body, body != ""
	}
	if body != "" || !s.cookieOriginAllowed(r) {
		return "", false
	}
	secure := s.cookieSecure(r)
	return refreshCookieCandidate(r, s.refreshCookieVariant(r, secure), s.refreshCookieVariant(r, !secure))
}

// cookieOriginAllowed guards cookie consumption and session establishment.
// Browser metadata can only narrow the declared deployment/request origin.
// Non-browser clients may omit Origin; opaque origins and cross-site requests
// cannot establish cookie sessions. Forwarded origin headers are never trusted.
func (s *Service) cookieOriginAllowed(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "", "same-origin", "none":
	default:
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	scheme := "http"
	if s.cookieSecure(r) {
		scheme = "https"
	}
	if strings.EqualFold(origin, scheme+"://"+r.Host) {
		return true
	}
	configured, ok := originFromBaseURL(s.cfg.FrontendURL)
	return ok && strings.EqualFold(origin, configured)
}

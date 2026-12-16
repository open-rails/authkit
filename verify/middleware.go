package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/logx"
	"github.com/open-rails/authkit/internal/reqmemo"
)

// Authenticator authenticates requests: a *Verifier, or an *authkit.Client,
// which also accepts its API keys and its remote applications' tokens.
type Authenticator interface {
	VerifyRequest(r *http.Request) (Claims, error)
}

// PermissionChecker checks an identity's authority in a group live;
// *authkit.Client is one. Can is false for an unknown group, an identity
// bound to another group or one without AuthKit's credential state,
// iam.ErrSessionRevoked once the identity's session is
// revoked, and iam.ErrUnknownPermission for an unregistered perm.
type PermissionChecker interface {
	Can(ctx context.Context, identity auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error)
	// KnownPermission reports whether perm is registered.
	KnownPermission(perm iam.Perm) bool
}

// DirectPermissionChecker is PermissionChecker without inherited root grants.
type DirectPermissionChecker interface {
	CanDirect(ctx context.Context, identity auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error)
}

// BatchPermissionChecker evaluates multiple (group, permission) checks in one
// batched authority read (*authkit.Client implements it).
type BatchPermissionChecker interface {
	CanBatch(ctx context.Context, identity auth.Identity, checks []iam.PermissionCheck) ([]bool, error)
}

// ScopeLister lists the live group IDs where an identity directly holds any
// role assignment (*authkit.Client implements it).
type ScopeLister interface {
	AssignedGroupIDs(ctx context.Context, identity auth.Identity) ([]string, error)
}

// SessionChecker checks the sign-in behind verified claims live;
// *authkit.Client is one. Both return nil or the error to answer:
// iam.ErrSessionRevoked, forbidden for a credential that carries no sign-in,
// or (CheckRecentSignIn) step_up_required carrying the step-up methods.
type SessionChecker interface {
	// CheckSession: the session or device key the token was minted from is
	// still active. A user's token carries one, as does a jwt-bearer token
	// of the issuer's own (its capability's device key).
	CheckSession(ctx context.Context, cl Claims) error
	// CheckRecentSignIn: CheckSession, and the user's own token, signed in
	// recently enough for a sensitive action, with the second factor when
	// the account has one.
	CheckRecentSignIn(ctx context.Context, cl Claims) error
}

// CredentialChecker rechecks previously verified user claims without verifying
// their original request again. Native authorities provide live account, sign-in
// and bound-group checks; unsupported credential forms return forbidden. It is
// separate from SessionChecker so existing authorities gain no new requirement.
type CredentialChecker interface {
	CheckCredential(ctx context.Context, cl Claims) error
}

// Authority authenticates requests and checks sessions and permissions live:
// what the live gates need. *authkit.Client is one.
type Authority interface {
	Authenticator
	PermissionChecker
	SessionChecker
}

// TenantActorResolver resolves a verified credential's live source-account
// ownership. *authkit.Client implements it.
type TenantActorResolver interface {
	ResolveTenantActor(ctx context.Context, verified auth.Verified) (iam.TenantActor, error)
}

// TenantMemberAuthority authenticates requests and resolves live tenant
// membership for RequireTenantMember. *authkit.Client implements it.
type TenantMemberAuthority interface {
	Authenticator() auth.Authenticator
	TenantActorResolver
}

// WithRequestMemo attaches a per-request memo to r's context when none is
// already present so verification, session liveness, and permission checks on
// the same HTTP request share live authority reads within a single request.
func WithRequestMemo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqmemo.From(r.Context()) == nil {
			r = r.WithContext(reqmemo.With(r.Context(), reqmemo.New()))
		}
		next.ServeHTTP(w, r)
	})
}

// Required authenticates every request through a, storing its claims and
// identity in the request context, and answers 401 otherwise. It is stateless:
// a token outlives its revoked session until it expires. The live gates
// (RequireSession, RequirePermission, Sensitive) include it.
//
// Stacked gates over the same a verify a request once: the first stores the
// claims and the later ones, and AuthenticateRequest and AuthenticateSession
// behind them, reuse them, so a DPoP proof is spent and an API key looked up
// once. Claims another authenticator verified, or verified for another
// credential, or stored by SetClaims are verified again.
func Required(a Authenticator) func(http.Handler) http.Handler {
	mustAuthenticator(a)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := verifiedBy(r.Context(), r, a); !ok {
				if reqmemo.From(r.Context()) == nil {
					r = r.WithContext(reqmemo.With(r.Context(), reqmemo.New()))
				}
				cl, err := a.VerifyRequest(r)
				if err != nil {
					writeAuthError(w, r, err)
					return
				}
				if cl.dpopNonce != "" {
					w.Header().Set("DPoP-Nonce", cl.dpopNonce)
				}
				r = setVerified(r, a, cl)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Optional is Required when the request carries an Authorization header and
// passes it through anonymously otherwise. A present but invalid credential
// is refused.
func Optional(a Authenticator) func(http.Handler) http.Handler {
	required := Required(a)
	return func(next http.Handler) http.Handler {
		authenticated := required(next)
		return WithRequestMemo(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				next.ServeHTTP(w, r)
				return
			}
			authenticated.ServeHTTP(w, r)
		}))
	}
}

// RequireSession is Required plus the session check: the session or device
// key the token was minted from is still active (not logged out, revoked,
// banned or deleted), or the request is 401 session_revoked. A user's token
// passes while its sign-in stands, and a jwt-bearer token while its
// capability's device key does; any other credential is 403 forbidden.
func RequireSession(a Authority) func(http.Handler) http.Handler {
	mustAuthenticator(a)
	return liveGate(a, a.CheckSession)
}

// Sensitive is RequireSession plus a recent sign-in of the user's own token:
// within the last 15 minutes, with the second factor when the account has
// one. A stale sign-in answers 401 step_up_required with the account's
// step-up methods and RFC 9470's challenge (`WWW-Authenticate: Bearer
// error="insufficient_user_authentication", max_age="900"`), which auth-ui
// handles; any other credential is 403 forbidden. Stack it after
// RequirePermission when a route needs both.
func Sensitive(a Authority) func(http.Handler) http.Handler {
	mustAuthenticator(a)
	return liveGate(a, a.CheckRecentSignIn)
}

func liveGate(a Authority, check func(context.Context, Claims) error) func(http.Handler) http.Handler {
	required := Required(a)
	return func(next http.Handler) http.Handler {
		return required(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cl, _ := ClaimsFromContext(r.Context())
			if err := check(r.Context(), cl); err != nil {
				if c := stepUpChallenge(err); c != nil {
					w.Header().Set("WWW-Authenticate", auth.Refuse(r, c).Header.Get("WWW-Authenticate"))
				}
				iam.WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// RequirePermission authenticates the request (it includes Required) and
// requires perm, checked live, in the group attached to the request
// (WithGroup, or an adapter's SetGroup). The check includes the token's
// session: once it is revoked the request is 401 session_revoked. A request
// with no group fails closed: 500 internal_error, logged with its route on
// a's Logger when it has one (authkit.Client does). It panics at construction
// on a perm a does not register.
func RequirePermission(a Authority, perm iam.Perm) func(http.Handler) http.Handler {
	return requirePermission(a, perm, iam.GroupRef{})
}

// RequirePermissionOn is RequirePermission in one fixed group, such as
// iam.RootGroup().
func RequirePermissionOn(a Authority, ref iam.GroupRef, perm iam.Perm) func(http.Handler) http.Handler {
	if ref.IsZero() {
		panic("authkit: RequirePermissionOn: the zero GroupRef addresses no group")
	}
	return requirePermission(a, perm, ref)
}

func requirePermission(a Authority, perm iam.Perm, fixed iam.GroupRef) func(http.Handler) http.Handler {
	mustAuthenticator(a)
	if !a.KnownPermission(perm) {
		panic(fmt.Sprintf("authkit: RequirePermission: permission %q is not registered in any persona catalog", perm))
	}
	required := Required(a)
	log := authorityLogger(a)
	return func(next http.Handler) http.Handler {
		return required(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ref, ok := fixed, !fixed.IsZero()
			if !ok {
				ref, ok = r.Context().Value(groupKey{}).(iam.GroupRef)
				ok = ok && !ref.IsZero()
			}
			if !ok {
				route := r.Pattern
				if route == "" {
					route = r.Method + " " + r.URL.Path
				}
				log.ErrorContext(r.Context(), "authkit: RequirePermission found no group on the request; attach one with verify.WithGroup or the adapter's SetGroup before it, or use RequirePermissionOn",
					"permission", perm.String(), "route", route)
				iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
				return
			}
			identity, _ := IdentityFromContext(r.Context())
			if _, bound := iam.StateOf(identity); !bound {
				iam.WriteError(w, errmodel.E(errmodel.CodeForbidden))
				return
			}
			allowed, err := a.Can(r.Context(), identity, ref, perm)
			switch {
			case errors.Is(err, iam.ErrSessionRevoked):
				iam.WriteError(w, err)
			case err != nil:
				if e := errmodel.As(err); e != nil && e.Status() < 500 {
					iam.WriteError(w, err)
					return
				}
				log.ErrorContext(r.Context(), "authkit: RequirePermission check failed", "permission", perm.String(), "error", err)
				iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
			case !allowed:
				iam.WriteError(w, errmodel.E(errmodel.CodeForbidden))
			default:
				next.ServeHTTP(w, r)
			}
		}))
	}
}

// PermissionRequirement pairs an optional fixed permission group with a
// required permission for RequireAnyPermission. When Group is zero,
// RequireAnyPermission uses the group attached to the request context
// (WithGroup or an adapter's SetGroup), matching RequirePermission.
type PermissionRequirement struct {
	Group      iam.GroupRef
	Permission iam.Perm
}

// RequireAnyPermission authenticates the request (it includes Required) and
// checks each (Group, Permission) requirement in order, succeeding as soon as
// one is allowed. Operational failures are preserved as 500 internal_error,
// 4xx/session errors are answered immediately, and if no requirement matches
// the request is refused with 403 forbidden. It panics at construction when a
// is nil, reqs is empty, or any permission is not registered.
func RequireAnyPermission(a Authority, reqs ...PermissionRequirement) func(http.Handler) http.Handler {
	mustAuthenticator(a)
	if len(reqs) == 0 {
		panic("authkit: RequireAnyPermission requires at least one PermissionRequirement")
	}
	checked := slices.Clone(reqs)
	for _, req := range checked {
		if !a.KnownPermission(req.Permission) {
			panic(fmt.Sprintf("authkit: RequireAnyPermission: permission %q is not registered in any persona catalog", req.Permission))
		}
	}
	required := Required(a)
	log := authorityLogger(a)
	batcher, hasBatch := a.(BatchPermissionChecker)
	return func(next http.Handler) http.Handler {
		return required(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, _ := IdentityFromContext(r.Context())
			if _, bound := iam.StateOf(identity); !bound {
				iam.WriteError(w, errmodel.E(errmodel.CodeForbidden))
				return
			}
			if hasBatch && len(checked) > 1 {
				ctxGroup, hasCtxGroup := r.Context().Value(groupKey{}).(iam.GroupRef)
				hasCtxGroup = hasCtxGroup && !ctxGroup.IsZero()
				checks := make([]iam.PermissionCheck, 0, len(checked))
				missingIdx := -1
				for i, req := range checked {
					ref := req.Group
					if ref.IsZero() {
						if !hasCtxGroup {
							missingIdx = i
							break
						}
						ref = ctxGroup
					}
					checks = append(checks, iam.PermissionCheck{Group: ref, Permission: req.Permission})
				}
				if len(checks) > 0 {
					results, err := batcher.CanBatch(r.Context(), identity, checks)
					switch {
					case errors.Is(err, iam.ErrSessionRevoked):
						iam.WriteError(w, err)
						return
					case err != nil:
						if e := errmodel.As(err); e != nil && e.Status() < 500 {
							iam.WriteError(w, err)
							return
						}
						log.ErrorContext(r.Context(), "authkit: RequireAnyPermission check failed", "error", err)
						iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
						return
					}
					for _, allowed := range results {
						if allowed {
							next.ServeHTTP(w, r)
							return
						}
					}
				}
				if missingIdx >= 0 {
					route := r.Pattern
					if route == "" {
						route = r.Method + " " + r.URL.Path
					}
					log.ErrorContext(r.Context(), "authkit: RequireAnyPermission found no group on the request; attach one with verify.WithGroup or the adapter's SetGroup before it, or set PermissionRequirement.Group",
						"permission", checked[missingIdx].Permission.String(), "route", route)
					iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
					return
				}
				iam.WriteError(w, errmodel.E(errmodel.CodeForbidden))
				return
			}
			for _, req := range checked {
				ref := req.Group
				if ref.IsZero() {
					var ok bool
					ref, ok = r.Context().Value(groupKey{}).(iam.GroupRef)
					if !ok || ref.IsZero() {
						route := r.Pattern
						if route == "" {
							route = r.Method + " " + r.URL.Path
						}
						log.ErrorContext(r.Context(), "authkit: RequireAnyPermission found no group on the request; attach one with verify.WithGroup or the adapter's SetGroup before it, or set PermissionRequirement.Group",
							"permission", req.Permission.String(), "route", route)
						iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
						return
					}
				}
				allowed, err := a.Can(r.Context(), identity, ref, req.Permission)
				switch {
				case errors.Is(err, iam.ErrSessionRevoked):
					iam.WriteError(w, err)
					return
				case err != nil:
					if e := errmodel.As(err); e != nil && e.Status() < 500 {
						iam.WriteError(w, err)
						return
					}
					log.ErrorContext(r.Context(), "authkit: RequireAnyPermission check failed", "permission", req.Permission.String(), "error", err)
					iam.WriteError(w, errmodel.E(errmodel.CodeInternalError))
					return
				case allowed:
					next.ServeHTTP(w, r)
					return
				}
			}
			iam.WriteError(w, errmodel.E(errmodel.CodeForbidden))
		}))
	}
}

// ResolveTenantMember authenticates r through a.Authenticator(), resolves the
// caller's live source-account ownership with a.ResolveTenantActor, and
// enforces actor.TenantID == tenantID. Behind RequireTenantMember over the
// same pointer authority and request credential it reuses the resolved actor
// without re-authenticating or repeating the live lookup.
func ResolveTenantMember(ctx context.Context, r *http.Request, a TenantMemberAuthority, tenantID iam.TenantID) (iam.TenantActor, error) {
	if a == nil {
		return iam.TenantActor{}, auth.ErrUnavailable
	}
	if r == nil {
		return iam.TenantActor{}, auth.ErrUnauthenticated
	}
	if tenantID.IsZero() {
		return iam.TenantActor{}, errors.Join(auth.ErrForbidden, iam.ErrTenantMismatch)
	}
	if ctx == nil {
		ctx = r.Context()
	}
	var actor iam.TenantActor
	var ok bool
	for _, c := range []context.Context{ctx, r.Context()} {
		if actor, ok = tenantActorBy(c, r, a); ok {
			break
		}
	}
	if !ok {
		authn := a.Authenticator()
		if authn == nil {
			return iam.TenantActor{}, auth.ErrUnavailable
		}
		m := memoForRequest(ctx, r)
		authReq := r
		if reqmemo.From(r.Context()) == nil {
			authReq = r.WithContext(reqmemo.With(r.Context(), m))
		}
		verified, err := authn.Authenticate(authReq)
		if err != nil {
			return iam.TenantActor{}, err
		}
		if verified == nil {
			return iam.TenantActor{}, auth.ErrUnauthenticated
		}
		actor, err = a.ResolveTenantActor(reqmemo.With(ctx, m), verified)
		if err != nil {
			return iam.TenantActor{}, err
		}
	}
	if actor.AccountID == "" || actor.TenantID != tenantID {
		return iam.TenantActor{}, errors.Join(auth.ErrForbidden, iam.ErrTenantMismatch)
	}
	return actor, nil
}

// RequireTenantMember authenticates the request through a.Authenticator(),
// resolves the caller's live source-account ownership with
// a.ResolveTenantActor, enforces actor.TenantID == tenantID, and memoizes the
// resolved iam.TenantActor on the request context (TenantActorFromContext).
// Stacked RequireTenantMember middlewares over the same pointer authority and
// request credential reuse the resolved actor without re-authenticating or
// repeating the live lookup. Refusals are translated cleanly through
// auth.Refuse and iam.ErrorResponse (401/403/503 with proper challenge headers
// and error codes). It panics at construction when a is nil or tenantID is zero.
func RequireTenantMember(a TenantMemberAuthority, tenantID iam.TenantID) func(http.Handler) http.Handler {
	if a == nil {
		panic("authkit: RequireTenantMember needs a TenantMemberAuthority (an *authkit.Client)")
	}
	if tenantID.IsZero() {
		panic("authkit: RequireTenantMember: the zero TenantID addresses no tenant")
	}
	log := authorityLogger(a)
	return func(next http.Handler) http.Handler {
		return WithRequestMemo(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, cached := tenantActorBy(r.Context(), r, a)
			actor, err := ResolveTenantMember(r.Context(), r, a, tenantID)
			if err != nil {
				writeTenantMemberRefusal(w, r, log, tenantID, err)
				return
			}
			if !cached {
				r = r.WithContext(context.WithValue(r.Context(), tenantActorKey{}, resolvedTenantActor{
					actor:      actor,
					by:         a,
					credential: credential(r),
				}))
			}
			next.ServeHTTP(w, r)
		}))
	}
}

type tenantActorKey struct{}

type resolvedTenantActor struct {
	actor      iam.TenantActor
	by         TenantMemberAuthority
	credential [2]string
}

func tenantActorBy(ctx context.Context, r *http.Request, a TenantMemberAuthority) (iam.TenantActor, bool) {
	v, ok := ctx.Value(tenantActorKey{}).(resolvedTenantActor)
	if !ok || v.by == nil || reflect.ValueOf(v.by).Kind() != reflect.Pointer || v.by != a || v.credential != credential(r) {
		return iam.TenantActor{}, false
	}
	return v.actor, true
}

// TenantActorFromContext returns the verified live tenant actor attached to ctx
// by RequireTenantMember.
func TenantActorFromContext(ctx context.Context) (iam.TenantActor, bool) {
	v, ok := ctx.Value(tenantActorKey{}).(resolvedTenantActor)
	return v.actor, ok && v.actor.AccountID != "" && !v.actor.TenantID.IsZero()
}

func writeTenantMemberRefusal(w http.ResponseWriter, r *http.Request, log *slog.Logger, tenantID iam.TenantID, err error) {
	refusalErr := err
	if e, ok := iam.AsError(err); ok {
		switch {
		case errors.Is(err, auth.ErrUnauthenticated),
			errors.Is(err, auth.ErrExpired),
			errors.Is(err, auth.ErrRevoked),
			errors.Is(err, auth.ErrSenderProofRequired),
			errors.Is(err, auth.ErrStepUpRequired),
			errors.Is(err, auth.ErrForbidden),
			errors.Is(err, auth.ErrUnavailable):
		case e.Status() == http.StatusUnauthorized:
			refusalErr = errors.Join(auth.ErrUnauthenticated, err)
		case e.Status() == http.StatusForbidden:
			refusalErr = errors.Join(auth.ErrForbidden, err)
		case e.Status() >= http.StatusInternalServerError:
			refusalErr = errors.Join(auth.ErrUnavailable, err)
		}
	}
	refusal := auth.Refuse(r, refusalErr)
	if refusal.Status >= http.StatusInternalServerError {
		log.ErrorContext(r.Context(), "authkit: RequireTenantMember check failed", "tenant_id", tenantID.String(), "error", err)
	}
	for name, values := range refusal.Header {
		w.Header()[name] = append([]string(nil), values...)
	}
	wireErr := tenantMemberWireError(err, refusal)
	status, body := iam.ErrorResponse(wireErr)
	if refusal.Status != 0 {
		status = refusal.Status
	}
	if len(refusal.Metadata) > 0 && len(body.Error.Metadata) == 0 {
		body.Error.Metadata = refusal.Metadata
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func tenantMemberWireError(err error, refusal auth.Refusal) error {
	if e := errmodel.As(err); e != nil && (e.Status() < http.StatusInternalServerError || e.Status() == http.StatusServiceUnavailable) {
		return err
	}
	switch {
	case errors.Is(err, auth.ErrStepUpRequired):
		return errmodel.E(errmodel.CodeStepUpRequired)
	case errors.Is(err, auth.ErrSenderProofRequired):
		return errmodel.E(errmodel.CodeSenderProofRequired)
	case errors.Is(err, auth.ErrRevoked):
		return errmodel.E(errmodel.CodeSessionRevoked)
	case errors.Is(err, auth.ErrExpired):
		return errmodel.E(errmodel.CodeTokenExpired)
	case errors.Is(err, auth.ErrUnauthenticated):
		return errmodel.E(errmodel.CodeUnauthenticated)
	case errors.Is(err, auth.ErrForbidden):
		return errmodel.E(errmodel.CodeForbidden)
	case refusal.Status == http.StatusServiceUnavailable:
		return errmodel.E(errmodel.CodeServerBusy)
	default:
		return errmodel.E(errmodel.CodeInternalError)
	}
}

// authorityLogger is a's Logger when it has one (authkit.Client does), else
// slog.Default().
func authorityLogger(a any) *slog.Logger {
	if l, ok := a.(interface{ Logger() *slog.Logger }); ok {
		return logx.Or(l.Logger())
	}
	return logx.Or(nil)
}

type groupKey struct{}

// WithGroup attaches the permission group a request acts in, for
// RequirePermission: the route's loader sets it once it has resolved the URL
// to its entity (a channel's group).
func WithGroup(ctx context.Context, ref iam.GroupRef) context.Context {
	return context.WithValue(ctx, groupKey{}, ref)
}

// mustAuthenticator panics on a nil authenticator: a route built without
// one is a programming error, caught when the route is built.
func mustAuthenticator(a Authenticator) {
	if a == nil {
		panic("authkit: middleware needs an authenticator (an *authkit.Client or a *verify.Verifier)")
	}
}

// writeAuthError answers a failed authentication: an AuthKit error keeps its
// code, anything else is 401 invalid_token.
func writeAuthError(w http.ResponseWriter, r *http.Request, err error) {
	DPoPChallenge(w, r, err)
	if errmodel.As(err) == nil {
		err = errmodel.E(errmodel.CodeInvalidToken, errmodel.WithCause(err))
	}
	iam.WriteError(w, err)
}

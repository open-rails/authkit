package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/reqmemo"
	"github.com/open-rails/authkit/verify"
)

// ResourceSignInWindow is how recent an access token's sign-in (auth_time,
// RFC 9068 §2.2.1) must be for CheckRecentSignIn: AuthKit's own window.
const ResourceSignInWindow = 15 * time.Minute

// IsResourceTokenRequest reports whether r presents an access token
// (at+jwt), by its unverified header: it only picks the verifier.
func IsResourceTokenRequest(r *http.Request) bool {
	token, _ := jose.RequestToken(r)
	typ, _, ok := jose.Unverified(token)
	return ok && resourceTokenType(typ)
}

// AuthenticateResource is r's authkit/auth Verified request for an access
// token minted for Config.Resource.ID (resourceVerified).
func (s *Engine) AuthenticateResource(r *http.Request) (auth.Verified, error) {
	m := reqmemo.From(r.Context())
	if m == nil {
		m = reqmemo.New()
		r = r.WithContext(reqmemo.With(r.Context(), m))
	}
	access, err := s.VerifyResourceRequest(r)
	if err != nil {
		return nil, verify.Refusal(r, err)
	}
	cl := access.Claims
	if access.Application == nil && cl.Kind == verify.TokenUser {
		if err := s.requirePG(); err != nil {
			return nil, errors.Join(auth.ErrUnavailable, err)
		}
		owner, err := s.credentialTenant(r.Context(), s.q, cl.Subject, cl.TenantID)
		if err != nil {
			if errors.Is(err, iam.ErrTenantMismatch) || errors.Is(err, pgx.ErrNoRows) {
				return nil, errors.Join(auth.ErrUnauthenticated, err)
			}
			return nil, errors.Join(auth.ErrUnavailable, err)
		}
		cl.TenantID = owner.String()
		access.Claims = cl
	}
	id, ok := cl.Identity()
	if !ok {
		return nil, auth.ErrUnauthenticated
	}
	if app := access.Application; app != nil {
		ctx, owner, err := s.remoteDirectoryContext(r.Context(), app.GroupID)
		if err != nil {
			if errors.Is(err, iam.ErrTenantMismatch) || errors.Is(err, iam.ErrGroupNotFound) {
				return nil, errors.Join(auth.ErrForbidden, err)
			}
			return nil, errors.Join(auth.ErrUnavailable, err)
		}
		r = r.WithContext(ctx)
		id.TenantID = ""
		if !owner.IsZero() {
			id.TenantID = owner.String()
		}
	}
	if access.Asserted {
		// The application's user, in the application's namespace.
		id.Issuer, id.Invoker = access.Application.Issuer, auth.Invoker{Issuer: access.Application.Issuer, ID: id.Subject}
	}
	v := resourceVerified{s: s, access: access, id: id, issuer: s.cfg.Issuer, memo: m}
	if g := access.Group(); g != "" {
		v.bound = auth.Scope{Authority: v.issuer, ID: g}
	}
	if app := access.Application; app != nil && cl.Kind == verify.TokenUser && (cl.Email != "" || cl.Username != "" || cl.Name != "") {
		// The issuer's contact for its user (OIDC Core §5.1), newest wins
		// over SCIM's copy; a failure never refuses the request.
		if err := s.RecordRemoteUserClaims(r.Context(), app.GroupID, app.Issuer, cl.Subject, RemoteUserClaims{
			Email: cl.Email, EmailVerified: cl.EmailVerified, Name: cl.Name, Username: cl.Username, UpdatedAt: cl.UpdatedAt,
		}); err != nil {
			s.log.WarnContext(r.Context(), "authkit: recording a trusted issuer's contact claims failed", "issuer", app.Issuer, "error", err)
		}
	}
	if access.Application == nil && cl.Kind == verify.TokenUser && id.SelfInvoked() && id.Email == "" && id.Username == "" {
		if u, err := s.User(r.Context(), iam.UserByID(id.Subject)); err == nil {
			v.id.Username, v.id.EmailVerified = u.Username, u.EmailVerified
			if u.Email != nil {
				v.id.Email = *u.Email
			}
		}
	}
	return v, nil
}

// Authenticate is r's authkit/auth Verified request for AuthKit's own routes
// that admit every credential (SCIM): an access token for Config.Resource.ID,
// else this deployment's own credentials (verify.AuthenticateSession).
func (s *Engine) Authenticate(r *http.Request) (auth.Verified, error) {
	if s.resource != nil && IsResourceTokenRequest(r) {
		return s.AuthenticateResource(r)
	}
	return verify.AuthenticateSession(r.Context(), s, r)
}

// resourceVerified is a verified access token for Config.Resource.ID.
//
//   - A trusted issuer's token acts in its application's group (BoundScope)
//     with what it carries, within the application's live role there and
//     the ceilings of its scopes.
//   - This deployment's own token for a user acts as that user, live, within
//     the ceilings of its scopes and of the resource's registration. One
//     exchanged for a group (group_id) acts there, and keeps the user's
//     root: permissions on root (authkit/auth Bound).
//   - A client's own token (client credentials) holds nothing.
type resourceVerified struct {
	s      *Engine
	access ResourceAccess
	id     auth.Identity
	issuer string
	bound  auth.Scope
	memo   *reqmemo.Memo
}

var (
	_ auth.PermissionChecker       = resourceVerified{}
	_ auth.DirectPermissionChecker = resourceVerified{}
	_ auth.BatchPermissionChecker  = resourceVerified{}
	_ auth.ScopeLister             = resourceVerified{}
	_ auth.RecentSignInChecker     = resourceVerified{}
	_ auth.Bound                   = resourceVerified{}
	_ auth.Asserted                = resourceVerified{}
)

func (v resourceVerified) Identity() auth.Identity { return v.id }

func (v resourceVerified) BoundScope() auth.Scope { return v.bound }

// ClientID is the OAuth client the token was issued to.
func (v resourceVerified) ClientID() string { return v.access.Claims.ClientID }

// Scopes are the scopes the token was granted.
func (v resourceVerified) Scopes() []string { return append([]string(nil), v.access.Claims.Scopes...) }

// Entitlements are the token's entitlements claim, its issuer's snapshot at
// mint; none for a token without one.
func (v resourceVerified) Entitlements() []string { return slices.Clone(v.access.Claims.Entitlements) }

// Asserted reports whether this deployment minted the token from a remote
// application's RFC 7523 assertion: its backend's token for one of its users.
func (v resourceVerified) Asserted() bool { return v.access.Asserted }

// Can checks permission live in the group scope.ID names, a scope of this
// deployment's issuer, and for a bound token only its own group, but a
// person's token exchanged for a group, which also holds the person's root:
// permissions on root.
func (v resourceVerified) Can(ctx context.Context, scope auth.Scope, permission string) (bool, error) {
	return v.can(ctx, scope, permission, false)
}

// CanDirect is Can restricted to assignments in scope itself.
func (v resourceVerified) CanDirect(ctx context.Context, scope auth.Scope, permission string) (bool, error) {
	return v.can(ctx, scope, permission, true)
}

// CanBatch evaluates multiple (Scope, Permission, Direct) checks in one batched
// authority read, preserving resourceVerified's bound-scope and root rules.
func (v resourceVerified) CanBatch(ctx context.Context, checks []auth.PermissionCheck) ([]bool, error) {
	if !v.access.Claims.ValidUntil.IsZero() && time.Now().After(v.access.Claims.ValidUntil) {
		return nil, errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired)
	}
	out := make([]bool, len(checks))
	if len(checks) == 0 {
		return out, nil
	}
	who, ok := v.authority()
	if !ok {
		return out, nil
	}
	var rootID string
	var iamChecks []iam.PermissionCheck
	var indices []int
	for i, c := range checks {
		if c.Scope.ID == "" || c.Permission == "" || c.Scope.Authority != v.issuer {
			continue
		}
		perm := ident.Perm(c.Permission)
		if v.bound != (auth.Scope{}) && c.Scope != v.bound {
			if v.access.ExchangedGroup == "" || perm.Persona() != iam.RootPersona() {
				continue
			}
			if rootID == "" {
				var err error
				rootID, err = v.s.RootGroupID(ctx)
				if err != nil {
					return nil, errors.Join(auth.ErrUnavailable, err)
				}
			}
			if c.Scope.ID != rootID {
				continue
			}
		}
		if !v.s.KnownPermission(perm) {
			continue
		}
		iamChecks = append(iamChecks, iam.PermissionCheck{
			Group:      iam.GroupByID(c.Scope.ID),
			Permission: perm,
			Direct:     c.Direct,
		})
		indices = append(indices, i)
	}
	if len(iamChecks) == 0 {
		return out, nil
	}
	results, err := v.s.CanBatch(reqmemo.With(ctx, v.memo), who, iamChecks)
	switch {
	case errors.Is(err, iam.ErrSessionRevoked):
		return nil, errors.Join(auth.ErrUnauthenticated, auth.ErrRevoked, err)
	case err != nil:
		return nil, errors.Join(auth.ErrUnavailable, err)
	}
	for j, idx := range indices {
		out[idx] = results[j]
	}
	return out, nil
}

// AssignedScopes returns the live scopes where this resource token's live
// authority directly holds a role assignment (respecting bound scopes).
func (v resourceVerified) AssignedScopes(ctx context.Context) ([]auth.Scope, error) {
	if !v.access.Claims.ValidUntil.IsZero() && time.Now().After(v.access.Claims.ValidUntil) {
		return nil, errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired)
	}
	who, ok := v.authority()
	if !ok {
		return nil, nil
	}
	ids, err := v.s.AssignedGroupIDs(reqmemo.With(ctx, v.memo), who)
	switch {
	case errors.Is(err, iam.ErrSessionRevoked):
		return nil, errors.Join(auth.ErrUnauthenticated, auth.ErrRevoked, err)
	case err != nil:
		return nil, errors.Join(auth.ErrUnavailable, err)
	}
	var rootID string
	if v.bound != (auth.Scope{}) && v.access.ExchangedGroup != "" {
		rootID, err = v.s.RootGroupID(ctx)
		if err != nil {
			return nil, errors.Join(auth.ErrUnavailable, err)
		}
	}
	scopes := make([]auth.Scope, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		sc := auth.Scope{Authority: v.issuer, ID: id}
		if v.bound != (auth.Scope{}) && sc != v.bound && (rootID == "" || id != rootID) {
			continue
		}
		scopes = append(scopes, sc)
	}
	return scopes, nil
}

func (v resourceVerified) can(ctx context.Context, scope auth.Scope, permission string, direct bool) (bool, error) {
	if !v.access.Claims.ValidUntil.IsZero() && time.Now().After(v.access.Claims.ValidUntil) {
		return false, errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired)
	}
	if scope.ID == "" || permission == "" || scope.Authority != v.issuer {
		return false, nil
	}
	perm := ident.Perm(permission)
	if v.bound != (auth.Scope{}) && scope != v.bound {
		if v.access.ExchangedGroup == "" || perm.Persona() != iam.RootPersona() {
			return false, nil
		}
		root, err := v.s.RootGroupID(ctx)
		if err != nil {
			return false, errors.Join(auth.ErrUnavailable, err)
		}
		if scope.ID != root {
			return false, nil
		}
	}
	if !v.s.KnownPermission(perm) {
		return false, nil
	}
	who, ok := v.authority()
	if !ok {
		return false, nil
	}
	checkCtx := reqmemo.With(ctx, v.memo)
	var allowed bool
	var err error
	if direct {
		allowed, err = v.s.CanDirect(checkCtx, who, iam.GroupByID(scope.ID), perm)
	} else {
		allowed, err = v.s.Can(checkCtx, who, iam.GroupByID(scope.ID), perm)
	}
	switch {
	case errors.Is(err, iam.ErrSessionRevoked):
		return false, errors.Join(auth.ErrUnauthenticated, auth.ErrRevoked, err)
	case err != nil:
		return false, errors.Join(auth.ErrUnavailable, err)
	}
	return allowed, nil
}

// authority is the identity whose live authority the token uses, narrowed
// to what it carries; false when it carries none.
func (v resourceVerified) authority() (auth.Identity, bool) {
	cl := v.access.Claims
	var who auth.Identity
	switch app := v.access.Application; {
	case app != nil:
		who = iam.Within(iam.PinnedTo(iam.ApplicationIdentity(app.ID), app.GroupID), ident.Perms(v.access.Permissions)...)
	case cl.Kind == verify.TokenUser:
		who = iam.InSession(iam.UserIdentity(cl.Subject), iam.SessionRef{SessionID: cl.SessionID, DeviceKeyID: cl.DeviceKeyID})
		if tenant, err := iam.ParseTenantID(cl.TenantID); err == nil {
			who = iam.InTenant(who, tenant)
		}
		if rc, ok := config.FindResourceServer(v.s.cfg.AuthorizationServer, v.s.cfg.Resource.ID); ok {
			who = iam.Within(who, ident.Perms(rc.Permissions)...)
		}
	default:
		return auth.Identity{}, false
	}
	if v.access.Scoped {
		who = iam.Within(who, v.access.Ceilings...)
	}
	_, ok := iam.StateOf(who)
	return who, ok
}

// CheckRecentSignIn is nil when the token's user signed in within
// ResourceSignInWindow (auth_time), and, for this deployment's own user on a
// session (an exchanged token), with a second factor when the account has
// one, as for the user's own token. A stale or unknown sign-in is an RFC 9470
// step-up: insufficient_user_authentication with max_age. A token with no
// sign-in of its own (a client's) is auth.ErrForbidden.
func (v resourceVerified) CheckRecentSignIn(ctx context.Context) error {
	cl := v.access.Claims
	if !cl.ValidUntil.IsZero() && time.Now().After(cl.ValidUntil) {
		return errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired)
	}
	if cl.Kind != verify.TokenUser || !v.id.SelfInvoked() {
		return auth.ErrForbidden
	}
	now := v.s.nowTime()
	fresh := !cl.AuthTime.IsZero() && !cl.AuthTime.After(now.Add(time.Minute)) && now.Sub(cl.AuthTime) <= ResourceSignInWindow
	if fresh && v.access.Application == nil && cl.SessionID != "" {
		enrolled, err := v.s.HasUsableMFA(ctx, cl.Subject)
		fresh = authflow.RecentSignIn(cl.AuthTime, cl.AMR, enrolled || err != nil, now)
	}
	if fresh {
		return nil
	}
	scheme := "Bearer"
	if cl.JWKThumbprint != "" {
		scheme = "DPoP"
	}
	maxAge := int(ResourceSignInWindow / time.Second)
	return &auth.Challenge{
		Err:      errors.Join(auth.ErrStepUpRequired, errors.New("the access token's sign-in is too old")),
		MaxAge:   ResourceSignInWindow,
		Header:   http.Header{"Www-Authenticate": {fmt.Sprintf(`%s error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age=%d`, scheme, maxAge)}},
		Metadata: map[string]any{"issuer": strings.TrimSpace(cl.Issuer), "max_age": maxAge},
	}
}

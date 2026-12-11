package authkit

import (
	"context"
	"errors"
	"net/http"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/reqmemo"
	"github.com/open-rails/authkit/verify"
)

// Authenticator is the Client as a library's auth.Authenticator (OpenRails'
// Routes.Auth): it says who a request is, and the library decides what to
// admit. It admits people (their access tokens) and applications (API keys)
// alike, checked live:
//
//   - Authenticate is verify.AuthenticateSession over the Client. A user's
//     token is refused once its sign-in is revoked or its account banned or
//     deleted; an API key passes while it is live. Behind a gate over the
//     Client (verify.Required, authkitgin.Required(client), …) it reuses the
//     gate's verification. A DPoP refusal is a *auth.Challenge carrying its
//     WWW-Authenticate and DPoP-Nonce.
//   - Its Verified's Can is Client.Can in the group scope.ID names, for a
//     scope of this deployment's issuer (Scope).
//   - Its CheckRecentSignIn is verify.Sensitive's check: a stale sign-in is
//     a *auth.Challenge with auth.ErrStepUpRequired, MaxAge 15 minutes and
//     the account's step-up methods as Metadata; a credential with no
//     sign-in of its own is auth.ErrForbidden.
//   - A user acting for themself carries their email and username, read from
//     the account (access tokens carry none).
//   - Its user Verified supports auth.CredentialChecker: original effective
//     expiry and live native or resource-user authority, without permissions,
//     recent sign-in or another verification. API keys, personal tokens and
//     client-credentials tokens are unsupported by this optional check.
//   - It is an auth.PermissionCatalog over Config.Roles.
//   - It is an auth.Root: its RootScope is Scope(ctx, iam.RootGroup()),
//     where root roles hold their root: permissions, so a library mounted
//     with root: permissions needs no scope from its host.
//
// With Config.Resource it also admits the RFC 9068 access tokens (at+jwt)
// minted for Resource.ID by this deployment's authorization server and by its
// trusted issuers, the remote applications (resourceVerified). Without it,
// like the Client's own API, it refuses them; Verifier.Authenticator takes
// them for other audiences.
//
// Every credential is verified once per call: a DPoP proof is spent by the
// first Authenticate of a request, so a library calls it once per request.
// Its Verified reports BoundScope (authkit/auth Bound): an API key's group,
// a trusted issuer's token's group, a group OAuth client's token's group;
// zero for a person's own sign-in. A resource access token's Verified also
// has ClientID() string and Scopes() []string, the client it was issued to
// and the scopes it was granted, and auth.Asserted: whether this
// deployment minted it from a remote application's RFC 7523 assertion (a
// backend's token for one of its users). Every Verified has Entitlements()
// []string, the token's entitlements claim: its issuer's snapshot at mint
// (this deployment's: Config.EntitlementClaims), none for a
// credential without one, such as an API key. The Authenticator lists the
// headers its credentials use (auth.Headers).
//
// The Client itself is not an auth.Authenticator.
func (a *Client) Authenticator() auth.Authenticator { return authenticator{a, &a.scope, true} }

// Authenticator is Client.Authenticator scoped to this TenantClient.
func (t *TenantClient) Authenticator() auth.Authenticator { return authenticator{t, &t.scope, true} }

// Authenticator is Client.Authenticator for this Verifier's audiences, a
// resource server's: it also admits the resource access tokens (at+jwt)
// minted for them, so an OAuth client acting for itself (client
// credentials) authenticates as an application. That token holds nothing in
// a group and has no sign-in of its own. Behind a gate over this Verifier it
// reuses the gate's verification, so a DPoP proof is spent once.
func (v *Verifier) Authenticator() auth.Authenticator {
	return authenticator{v, &v.client.scope, false}
}

// Scope is the group ref names as a library's Can checks it:
// {Authority: Config.Issuer, ID: the group's id}. Scope(ctx,
// iam.RootGroup()) is where root roles hold their permissions. A deleted or
// unknown group is iam.ErrGroupNotFound.
func (a *Client) Scope(ctx context.Context, ref iam.GroupRef) (auth.Scope, error) {
	return a.scope.scopeOf(ctx, ref)
}

// Scope is Client.Scope for this TenantClient.
func (t *TenantClient) Scope(ctx context.Context, ref iam.GroupRef) (auth.Scope, error) {
	return t.scope.scopeOf(ctx, ref)
}

func (s *clientScope) scopeOf(ctx context.Context, ref iam.GroupRef) (auth.Scope, error) {
	g, err := s.engine.Group(s.groupContext(ctx), ref)
	switch {
	case err != nil:
		return auth.Scope{}, err
	case g.DeletedAt != nil:
		return auth.Scope{}, iam.ErrGroupNotFound
	}
	return auth.Scope{Authority: s.engine.Config().Issuer, ID: g.ID}, nil
}

type authenticator struct {
	authority verify.Authority
	scope     *clientScope
	resource  bool
}

var (
	_ auth.PermissionCatalog = authenticator{}
	_ auth.Headers           = authenticator{}
	_ auth.Root              = authenticator{}
)

// RootScope is the root group as Can checks it (Scope(ctx,
// iam.RootGroup())), its id read once. auth.ErrUnavailable when it cannot be
// read.
func (a authenticator) RootScope(ctx context.Context) (auth.Scope, error) {
	id, err := a.scope.engine.RootGroupID(ctx)
	if err != nil {
		return auth.Scope{}, errors.Join(auth.ErrUnavailable, err)
	}
	return auth.Scope{Authority: a.scope.engine.Config().Issuer, ID: id}, nil
}

// AllowedHeaders are the request headers credentials travel in: a token
// (RFC 6750 §2.1) and its DPoP proof (RFC 9449 §4.1).
func (authenticator) AllowedHeaders() []string { return []string{"Authorization", "DPoP"} }

// ExposedHeaders are the response headers a refusal carries: its challenge
// (RFC 6750 §3, RFC 9470) and a DPoP nonce (RFC 9449 §9).
func (authenticator) ExposedHeaders() []string { return []string{"WWW-Authenticate", "DPoP-Nonce"} }

func (a authenticator) Authenticate(r *http.Request) (auth.Verified, error) {
	if r == nil {
		return nil, auth.ErrUnauthenticated
	}
	if a.resource && a.scope.engine.ResourceEnabled() && engine.IsResourceTokenRequest(r) {
		return a.scope.engine.AuthenticateResource(r)
	}
	m := reqmemo.From(r.Context())
	if m == nil {
		m = reqmemo.New()
	}
	v, err := verify.AuthenticateSession(reqmemo.With(r.Context(), m), a.authority, r)
	if err != nil {
		return nil, err
	}
	id := v.Identity()
	if id.SubjectKind != auth.SubjectUser || !id.SelfInvoked() || id.Email != "" || id.Username != "" {
		return v, nil
	}
	if email, emailVerified, username, ok := m.Contact(id.Subject); ok {
		id.Username, id.EmailVerified = username, emailVerified
		if email != nil {
			id.Email = *email
		}
	} else if u, err := a.scope.engine.User(a.scope.operationContext(r.Context()), iam.UserByID(id.Subject)); err == nil {
		id.Username, id.EmailVerified = u.Username, u.EmailVerified
		if u.Email != nil {
			id.Email = *u.Email
		}
	}
	return contacted{v, id}, nil
}

// KnownPermission reports whether permission is one registered permission,
// never a pattern.
func (a authenticator) KnownPermission(permission string) bool {
	return a.scope.engine.KnownPermission(ident.Perm(permission))
}

// entitled is the Entitlements capability every Verified of an
// Authenticator has (ContentKit's access.Entitled).
type entitled interface{ Entitlements() []string }

// contacted is a Verified whose identity carries the account's contact.
type contacted struct {
	auth.Verified
	id auth.Identity
}

func (v contacted) Identity() auth.Identity { return v.id }

func (v contacted) CheckCredential(ctx context.Context) error {
	checker, ok := v.Verified.(auth.CredentialChecker)
	if !ok {
		return auth.ErrForbidden
	}
	return checker.CheckCredential(ctx)
}

func (v contacted) Can(ctx context.Context, scope auth.Scope, permission string) (bool, error) {
	c, ok := v.Verified.(auth.PermissionChecker)
	if !ok {
		return false, nil
	}
	return c.Can(ctx, scope, permission)
}

func (v contacted) CanDirect(ctx context.Context, scope auth.Scope, permission string) (bool, error) {
	c, ok := v.Verified.(auth.DirectPermissionChecker)
	if !ok {
		return false, nil
	}
	return c.CanDirect(ctx, scope, permission)
}

func (v contacted) BoundScope() auth.Scope {
	if b, ok := v.Verified.(auth.Bound); ok {
		return b.BoundScope()
	}
	return auth.Scope{}
}

func (v contacted) Entitlements() []string {
	if e, ok := v.Verified.(entitled); ok {
		return e.Entitlements()
	}
	return nil
}

func (v contacted) CheckRecentSignIn(ctx context.Context) error {
	c, ok := v.Verified.(auth.RecentSignInChecker)
	if !ok {
		return auth.ErrForbidden
	}
	return c.CheckRecentSignIn(ctx)
}

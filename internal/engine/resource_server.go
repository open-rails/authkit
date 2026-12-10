package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/cachepolicy"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/netguard"
	"github.com/open-rails/authkit/verify"
	"github.com/open-rails/helpers/cache"
)

// The resource server (Config.Resource) verifies the RFC 9068 access tokens
// minted for Resource.ID: this deployment's own authorization server's, and
// its trusted issuers', the enabled remote applications of live groups. Each
// token is validated per RFC 9068 §4 (typ at+jwt, iss, aud, signature,
// times) and presented per RFC 6750 or, when bound (cnf.jkt), RFC 9449 with
// a proof and a server nonce. A trusted issuer's token acts within its
// application's group; its keys come from the registry, read live, so a
// disabled application's tokens stop on the next request.

// ResourceAccess is a verified access token for Config.Resource.ID.
type ResourceAccess struct {
	Claims verify.Claims
	// Application is the remote application the token acts through: the
	// trusted issuer that minted it, or the one whose assertion this
	// deployment redeemed for it (Asserted, RFC 7523). Nil for this
	// deployment's own users and clients.
	Application *iam.RemoteApplication
	// Asserted is a token this deployment minted for an application's user
	// (OAuthRemoteAssertion): its sub is in the application's namespace.
	Asserted bool
	// Permissions are what a trusted issuer's token carries: its
	// permissions claim and the grants of the roles its roles claim maps to
	// (RoleMap). Its application's role bounds them.
	Permissions []string
	// Ceilings are the permission ceilings the token's scopes grant
	// (Config.Resource.Scopes); nil when no scope ceiling applies.
	Ceilings []iam.Perm
	Scoped   bool
	// ClientGroup is the group whose OAuth client the token was issued to
	// (a third-party client): it acts only there.
	ClientGroup string
	// ExchangedGroup is the group a person's own token was exchanged for
	// (group_id): it acts there, and keeps the person's root: permissions.
	ExchangedGroup string
}

// Group is the group the token is bound to: its application's, its group
// client's, or the one it was exchanged for.
func (a ResourceAccess) Group() string {
	switch {
	case a.Application != nil:
		return a.Application.GroupID
	case a.ClientGroup != "":
		return a.ClientGroup
	}
	return a.ExchangedGroup
}

const (
	registeredIssuerIdleTTL = 24 * time.Hour
	maxRegisteredIssuers    = 4096
)

type registeredIssuer struct {
	updatedAt  time.Time
	lastUsedAt time.Time
}

type resourceServer struct {
	s *Engine
	v *verify.Verifier
	// assertions verifies trusted issuers' RFC 7523 assertions, whose aud
	// is the token endpoint.
	assertions *verify.Verifier
	// metadata fetches issuer metadata (RFC 8414) for applications without
	// a jwks_uri, through the same guarded client as their keys.
	metadata *http.Client
	// jwksURIs is each such issuer's discovered jwks_uri, under the issuer
	// keys' cache policy: one fetch at a time, none again within a failed
	// one's backoff.
	jwksURIs *cache.Cache[string, string]

	mu sync.Mutex
	// registered is when each trusted issuer's keys were last given to v:
	// its application's UpdatedAt and last verification use time.
	registered map[string]registeredIssuer
	// private fetches for the issuers the host declared (privateIssuers).
	private        *http.Client
	privateIssuers map[string]bool
}

func (s *Engine) newResourceServer() (*resourceServer, error) {
	rc := s.cfg.Resource
	// Fetches refuse private addresses but for the applications the host
	// declared (iam.RemoteApplication.PrivateNetwork), and on a loopback
	// issuer.
	client := netguard.Client(netguard.DefaultTimeout, config.Tuned(s.cfg).PrivateNetworkJWKS)
	private := netguard.Client(netguard.DefaultTimeout, true)
	opts := []verify.VerifierOption{
		verify.WithHTTPClient(client),
		verify.WithDPoP(s.redis),
		verify.WithReplayStore(s.replayStore),
		verify.WithStoredDPoPNonces(),
		verify.WithPublicURL(config.ResourceOrigin(rc)),
		verify.WithLogger(s.log),
	}
	if s.resourceHosts != nil {
		opts = append(opts, verify.WithPublicHosts(s.resourceHosts))
	}
	rs := &resourceServer{
		s:              s,
		v:              verify.NewVerifier(opts...),
		assertions:     verify.NewVerifier(verify.WithSkew(authflow.AssertionSkew), verify.WithHTTPClient(client), verify.WithLogger(s.log)),
		metadata:       client,
		private:        private,
		privateIssuers: map[string]bool{},
		registered:     map[string]registeredIssuer{},
	}
	rs.jwksURIs = cachepolicy.New(cachepolicy.IssuerMetadata(), s.log, rs.discoverAll)
	if err := rs.v.AddIssuer(s.cfg.Issuer, []string{rc.ID}, verify.IssuerOptions{KeySource: s.keys, IsLocal: true}); err != nil {
		return nil, err
	}
	return rs, nil
}

// ResourceEnabled reports whether Config.Resource admits access tokens.
func (s *Engine) ResourceEnabled() bool { return s.resource != nil }

// VerifyResourceRequest verifies r's access token for Config.Resource.ID.
// Its errors are verify's, for verify.Refusal.
func (s *Engine) VerifyResourceRequest(r *http.Request) (ResourceAccess, error) {
	if s.resource == nil {
		return ResourceAccess{}, errmodel.E(errmodel.CodeUnsupportedTokenTyp)
	}
	return s.resource.verify(r)
}

func (rs *resourceServer) verify(r *http.Request) (ResourceAccess, error) {
	ctx := r.Context()
	token, _ := jose.RequestToken(r)
	if token == "" {
		return ResourceAccess{}, errmodel.E(errmodel.CodeUnauthenticated)
	}
	typ, unverified, ok := jose.Unverified(token)
	if !ok || !resourceTokenType(typ) {
		return ResourceAccess{}, errmodel.E(errmodel.CodeUnsupportedTokenTyp)
	}
	var out ResourceAccess
	if iss := jose.String(unverified, "iss"); iss != rs.s.cfg.Issuer {
		app, err := rs.trusted(ctx, iss)
		if err != nil {
			return ResourceAccess{}, err
		}
		out.Application = app
	}
	cl, err := rs.v.VerifyRequest(r)
	if err != nil {
		return ResourceAccess{}, err
	}
	if !cl.IsResourceToken() || strings.TrimSpace(cl.Subject) == "" {
		return ResourceAccess{}, errmodel.E(errmodel.CodeInvalidToken)
	}
	out.Claims = cl
	if out.Application == nil {
		if out.Application, out.ClientGroup, err = rs.ownToken(ctx, &out.Claims); err != nil {
			return ResourceAccess{}, err
		}
		cl = out.Claims
		out.Asserted = out.Application != nil
		if out.ExchangedGroup, err = rs.exchangedGroup(ctx, out, cl); err != nil {
			return ResourceAccess{}, err
		}
	}
	if app := out.Application; app != nil {
		out.Permissions = append([]string(nil), cl.Permissions...)
		for _, name := range cl.Roles {
			if role, ok := app.RoleMap[name]; ok {
				grants, err := rs.s.roleGrants(ctx, rs.s.pg, groupTarget{ID: app.GroupID, Persona: role.Persona()}, role)
				switch {
				case err == nil:
					out.Permissions = append(out.Permissions, grants...)
				case !errors.Is(err, iam.ErrRoleNotAssignable):
					return ResourceAccess{}, errmodel.Internal("resource_role_map", err)
				}
			}
		}
		if cl.Kind == verify.TokenUser {
			granted, err := rs.s.remoteUserGrants(ctx, app.GroupID, app.Issuer, cl.Subject)
			if err != nil {
				return ResourceAccess{}, errmodel.Internal("resource_remote_user_role", err)
			}
			out.Permissions = append(out.Permissions, granted...)
		}
	}
	out.Ceilings, out.Scoped = rs.ceilings(cl.Scopes)
	if out.ClientGroup != "" && !out.Scoped {
		// A group client's token holds only what its scopes grant: never
		// the user's own authority in the group (its staff's, say).
		out.Ceilings, out.Scoped = []iam.Perm{}, true
	}
	return out, nil
}

// trusted is the enabled remote application of a live group whose issuer is
// iss, its keys given to the verifier.
func (rs *resourceServer) trusted(ctx context.Context, iss string) (*iam.RemoteApplication, error) {
	if iss == "" {
		return nil, errmodel.E(errmodel.CodeBadIssuer)
	}
	app, err := rs.s.GetRemoteApplication(ctx, iss)
	switch {
	case errors.Is(err, iam.ErrRemoteApplicationNotFound), errors.Is(err, iam.ErrInvalidRemoteApplication), errors.Is(err, iam.ErrGroupNotFound):
		if rs.hasRegistered(iss) {
			rs.s.evictIssuerKeys(iss)
		}
		return nil, errmodel.E(errmodel.CodeBadIssuer)
	case err != nil:
		return nil, errmodel.Internal("resource_issuer", err)
	}
	if err := rs.register(ctx, *app); err != nil {
		return nil, err
	}
	return app, nil
}

func (rs *resourceServer) hasRegistered(issuer string) bool {
	rs.mu.Lock()
	_, ok := rs.registered[strings.TrimSpace(issuer)]
	rs.mu.Unlock()
	return ok
}

func (rs *resourceServer) registeredIssuers() []string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]string, 0, len(rs.registered))
	for iss := range rs.registered {
		out = append(out, iss)
	}
	return out
}

func (rs *resourceServer) evictIdle(now time.Time) {
	var stale []string
	rs.mu.Lock()
	for iss, rec := range rs.registered {
		if !rec.lastUsedAt.IsZero() && now.Sub(rec.lastUsedAt) > registeredIssuerIdleTTL {
			stale = append(stale, iss)
		}
	}
	rs.mu.Unlock()
	for _, iss := range stale {
		rs.s.evictIssuerKeys(iss)
	}
}

// register gives the verifier app's current keys: its static keys, its
// jwks_uri, or the jwks_uri of its RFC 8414 metadata.
func (rs *resourceServer) register(ctx context.Context, app iam.RemoteApplication) error {
	now := rs.s.nowTime()
	rs.mu.Lock()
	rec, done := rs.registered[app.Issuer]
	if done && rec.updatedAt.Equal(app.UpdatedAt) {
		rec.lastUsedAt = now
		rs.registered[app.Issuer] = rec
		rs.mu.Unlock()
		return nil
	}
	rs.mu.Unlock()
	keys := verify.IssuerOptions{Keys: app.PublicKeys}
	rs.mu.Lock()
	rs.privateIssuers[app.Issuer] = app.PrivateNetwork
	rs.mu.Unlock()
	if app.Mode == iam.RemoteApplicationModeJWKS || len(app.PublicKeys) == 0 {
		uri := app.JWKSURI
		if uri == "" {
			found, err := rs.jwksURIs.Get(ctx, []string{app.Issuer})
			var ok bool
			if uri, ok = found[app.Issuer]; !ok {
				return errmodel.E(errmodel.CodeIssuerKeysUnavailable, errmodel.WithCause(cmp.Or(err, errNoMetadata)))
			}
		}
		keys = verify.IssuerOptions{JWKSURI: uri}
		if app.PrivateNetwork {
			keys.HTTPClient = rs.private
		}
	}
	if err := rs.v.AddIssuer(app.Issuer, []string{rs.s.cfg.Resource.ID}, keys); err != nil {
		return errmodel.Internal("resource_issuer_keys", err)
	}
	if endpoint := rs.s.oauthTokenEndpoint(); endpoint != "" {
		if err := rs.assertions.AddIssuer(app.Issuer, []string{endpoint}, keys); err != nil {
			return errmodel.Internal("resource_issuer_keys", err)
		}
	}
	var evict []string
	rs.mu.Lock()
	if _, exists := rs.registered[app.Issuer]; !exists && len(rs.registered) >= maxRegisteredIssuers {
		for iss, r := range rs.registered {
			if !r.lastUsedAt.IsZero() && now.Sub(r.lastUsedAt) > registeredIssuerIdleTTL {
				evict = append(evict, iss)
			}
		}
		if len(rs.registered)-len(evict) >= maxRegisteredIssuers {
			var oldestIss string
			var oldestAt time.Time
			for iss, r := range rs.registered {
				if oldestIss == "" || r.lastUsedAt.Before(oldestAt) {
					oldestIss, oldestAt = iss, r.lastUsedAt
				}
			}
			if oldestIss != "" {
				evict = append(evict, oldestIss)
			}
		}
		for _, iss := range evict {
			delete(rs.registered, iss)
			delete(rs.privateIssuers, iss)
		}
	}
	rs.registered[app.Issuer] = registeredIssuer{updatedAt: app.UpdatedAt, lastUsedAt: now}
	rs.mu.Unlock()
	for _, iss := range evict {
		rs.v.RemoveIssuer(iss)
		rs.assertions.RemoveIssuer(iss)
		rs.jwksURIs.Invalidate(iss)
	}
	return nil
}

var errNoMetadata = errors.New("issuer metadata unavailable")

// discoverAll is jwksURIs' load: each issuer's discovered jwks_uri.
func (rs *resourceServer) discoverAll(ctx context.Context, issuers []string) (map[string]string, error) {
	out := make(map[string]string, len(issuers))
	var errs []error
	for _, issuer := range issuers {
		uri, err := rs.discover(ctx, issuer)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out[issuer] = uri
	}
	return out, errors.Join(errs...)
}

// discover reads issuer's jwks_uri from its authorization server metadata
// (RFC 8414 §3), else its OpenID Provider metadata; the metadata must name
// issuer itself (RFC 8414 §3.3).
func (rs *resourceServer) discover(ctx context.Context, issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("issuer %q is not a URL", issuer)
	}
	oauth := *u
	oauth.Path = "/.well-known/oauth-authorization-server" + strings.TrimRight(u.Path, "/")
	var lastErr error
	for _, metadata := range []string{oauth.String(), strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"} {
		uri, err := rs.jwksURI(ctx, issuer, metadata)
		if err == nil {
			return uri, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func (rs *resourceServer) jwksURI(ctx context.Context, issuer, metadata string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, netguard.DefaultTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata, nil)
	if err != nil {
		return "", err
	}
	client := rs.metadata
	rs.mu.Lock()
	if rs.privateIssuers[issuer] {
		client = rs.private
	}
	rs.mu.Unlock()
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		_ = res.Body.Close()
	}()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", metadata, res.StatusCode)
	}
	var m struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&m); err != nil {
		return "", fmt.Errorf("%s: %w", metadata, err)
	}
	if m.Issuer != issuer {
		return "", fmt.Errorf("%s names issuer %q", metadata, m.Issuer)
	}
	rs.mu.Lock()
	private := rs.privateIssuers[issuer]
	rs.mu.Unlock()
	if err := validateJWKSURI(m.JWKSURI, private || config.Tuned(rs.s.cfg).PrivateNetworkJWKS); err != nil {
		return "", fmt.Errorf("%s: %w", metadata, err)
	}
	return m.JWKSURI, nil
}

// evictIssuerKeys drops cached verification keys and discovered metadata for
// issuer from the resource server verifiers (access tokens and remote
// assertions) and the private_key_jwt client assertion verifier.
func (s *Engine) evictIssuerKeys(issuer string) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return
	}
	if rs := s.resource; rs != nil {
		rs.mu.Lock()
		delete(rs.registered, issuer)
		delete(rs.privateIssuers, issuer)
		rs.mu.Unlock()
		rs.v.RemoveIssuer(issuer)
		rs.assertions.RemoveIssuer(issuer)
		rs.jwksURIs.Invalidate(issuer)
	}
	s.evictClientAssertion(issuer)
}

// ownToken checks a token of this deployment's authorization server: issued
// to a registered client, live (a disabled or deleted group client's is
// refused), and for a user, on a sign-in that still stands; or redeemed for
// a trusted application's user (OAuthRemoteAssertion), whose application,
// named by client_id, must still be trusted. group is a group client's.
// A user's token of a group client with pairwise subjects names them: cl
// takes the user and session they stand for, as this deployment knows them.
func (rs *resourceServer) ownToken(ctx context.Context, cl *verify.Claims) (app *iam.RemoteApplication, group string, err error) {
	client, ok, err := rs.s.OAuthClient(ctx, cl.ClientID)
	if err != nil {
		return nil, "", errmodel.Internal("resource_client", err)
	}
	if !ok {
		if strings.HasPrefix(cl.ClientID, config.GroupClientIDPrefix) || cl.Kind != verify.TokenUser {
			return nil, "", errmodel.E(errmodel.CodeInvalidToken)
		}
		app, err := rs.s.GetRemoteApplication(ctx, cl.ClientID)
		switch {
		case errors.Is(err, iam.ErrRemoteApplicationNotFound), errors.Is(err, iam.ErrInvalidRemoteApplication):
			return nil, "", errmodel.E(errmodel.CodeInvalidToken)
		case err != nil:
			return nil, "", errmodel.Internal("resource_issuer", err)
		}
		return app, "", nil
	}
	if client.Group != nil {
		group = client.Group.GroupID
	}
	if cl.Kind != verify.TokenUser {
		return nil, group, nil
	}
	userID, sessionID, err := rs.s.clientAccount(ctx, client, cl.Subject, cl.SessionID)
	switch {
	case errors.Is(err, errUnknownSubject):
		return nil, "", iam.ErrSessionRevoked
	case err != nil:
		return nil, "", errmodel.Internal("resource_subject", err)
	}
	cl.Subject, cl.SessionID = userID, sessionID
	if err := rs.userTokenStands(ctx, *cl); err != nil {
		return nil, "", err
	}
	return nil, group, nil
}

// userTokenStands rechecks an already registered client's native user session.
// It performs no issuer registration, key retrieval or signature verification.
func (rs *resourceServer) userTokenStands(ctx context.Context, cl verify.Claims) error {
	if err := rs.s.requirePG(); err != nil {
		return err
	}
	ref := iam.SessionRef{SessionID: cl.SessionID, DeviceKeyID: cl.DeviceKeyID}
	if ref.IsZero() {
		return iam.ErrSessionRevoked
	}
	usable, signedIn, err := userLive(ctx, rs.s.pg, cl.Subject, ref)
	switch {
	case err != nil:
		return errmodel.Internal("resource_session", err)
	case !usable || !signedIn:
		return iam.ErrSessionRevoked
	}
	return nil
}

// exchangedGroup is the live group a person's own token was exchanged for
// (group_id); "" for any other token. A token of a group since deleted is
// refused, as its session ending would be.
func (rs *resourceServer) exchangedGroup(ctx context.Context, out ResourceAccess, cl verify.Claims) (string, error) {
	if cl.Group == nil || out.Application != nil || out.ClientGroup != "" || cl.Kind != verify.TokenUser {
		return "", nil
	}
	g, err := rs.s.groupStore().groupByID(ctx, cl.Group.GroupID)
	switch {
	case errors.Is(err, iam.ErrGroupNotFound):
		return "", iam.ErrSessionRevoked
	case err != nil:
		return "", errmodel.Internal("resource_group", err)
	case g.DeletedAt != nil:
		return "", iam.ErrSessionRevoked
	}
	return g.ID, nil
}

// ceilings are the permission ceilings scopes grant, when Resource.Scopes
// declares any: a scope not declared grants none.
func (rs *resourceServer) ceilings(scopes []string) ([]iam.Perm, bool) {
	declared := rs.s.cfg.Resource.Scopes
	if len(declared) == 0 {
		return nil, false
	}
	out := []iam.Perm{}
	for _, scope := range scopes {
		for _, p := range declared[scope] {
			out = append(out, ident.Perm(p))
		}
	}
	return out, true
}

func resourceTokenType(typ string) bool {
	return strings.EqualFold(typ, jose.ResourceAccessTokenType) || strings.EqualFold(typ, "application/"+jose.ResourceAccessTokenType)
}

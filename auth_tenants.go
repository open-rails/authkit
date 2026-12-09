package authkit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/tenancy"
)

// TenantClient is a tenant-scoped view returned by Client.ForTenant. It borrows
// the owning Client's engine, pools, keys and worker lifecycle without exposing
// deployment lifecycle or tenant-provisioning methods.
//
// Its group reads and lifecycle see only its tenant's groups and root.
// TenantClient implements verify.Authority and verify.TenantMemberAuthority.
type TenantClient struct {
	scope clientScope
}

// TenantsClient manages tenant provisioning and lookup on the owning Client.
type TenantsClient struct {
	scope *clientScope
}

// Tenants returns the tenant provisioning and lookup sub-client.
func (a *Client) Tenants() *TenantsClient { return &TenantsClient{scope: &a.scope} }

// Create explicitly provisions one canonical tenant under its ID and name
// (Slug, normalized by iam.NormalizeTenantSlug). It creates no account, role
// assignment, credential, or application. Repeating it with the same ID and
// name is safe; the ID under another name is iam.ErrTenantConflict, and a name
// another tenant holds, now or as an unexpired former name, is
// iam.ErrTenantNameTaken. A single-tenant deployment (Config.Tenancy) refuses
// any ID but its own tenant's with iam.ErrSingleTenant. Native calls are a
// trusted host interface; HTTP provisioning requires root:tenants:manage.
func (c *TenantsClient) Create(ctx context.Context, tenant iam.Tenant) error {
	return c.scope.engine.CreateTenant(ctx, tenant)
}

// Get reads one tenant by its ID.
func (c *TenantsClient) Get(ctx context.Context, id iam.TenantID) (iam.Tenant, error) {
	return c.scope.engine.Tenant(ctx, id)
}

// Rename gives a tenant a new name. Its ID, and so its accounts, tokens, keys
// and grants, are unchanged. The old name keeps resolving to it, and no other
// tenant may claim it, as Config.Tenants.FormerNames says; the tenant may take
// a former name of its own back. A name another tenant holds is
// iam.ErrTenantNameTaken.
func (c *TenantsClient) Rename(ctx context.Context, id iam.TenantID, slug string) (iam.Tenant, error) {
	return c.scope.engine.RenameTenant(ctx, id, slug)
}

// Resolve finds the tenant a name belongs to: its current name, or a former
// name that still forwards. The returned Slug is the current name. An unknown
// name is iam.ErrTenantNotFound.
func (c *TenantsClient) Resolve(ctx context.Context, slug string) (iam.Tenant, error) {
	return c.scope.engine.ResolveTenant(ctx, slug)
}

// ForTenant selects an existing tenant for native account operations and HTTP
// dispatch. It borrows this client's engine, pools, keys and worker lifecycle.
// Selecting a tenant does not grant the caller any authority in it. The view's
// group reads and lifecycle see only the tenant's groups and root.
// Single-tenant, only the deployment's tenant is selectable; another is
// iam.ErrSingleTenant.
func (a *Client) ForTenant(ctx context.Context, id iam.TenantID) (*TenantClient, error) {
	if a == nil || a.scope.engine == nil {
		return nil, errors.New("authkit: tenant view requires a client")
	}
	if err := a.scope.engine.SelectTenant(ctx, id); err != nil {
		return nil, err
	}
	s := a.scope
	s.tenantID = id
	return &TenantClient{scope: s}, nil
}

// TenantID is the tenant this Client's operations act in when the request
// selects none: the default, which single-tenant is the database's one tenant.
// Zero is none: multi-tenant without DefaultTenantID, where such operations are
// iam.ErrTenantRequired.
func (a *Client) TenantID() iam.TenantID { return a.scope.tenantIDValue() }

// TenantID is the tenant this TenantClient acts in.
func (t *TenantClient) TenantID() iam.TenantID { return t.scope.tenantIDValue() }

// Handler serves AuthKit's HTTP surface pinned to this tenant; nil when
// Config.HTTP is zero.
func (t *TenantClient) Handler() http.Handler { return t.scope.handler() }

// Mount registers every route's pattern on mux (a GET pattern also serves
// HEAD), all served by this TenantClient's Handler.
func (t *TenantClient) Mount(mux *http.ServeMux) error { return t.scope.mountMux(mux) }

// ResolveTenantActor returns verified, live source-account ownership. It is
// deliberately independent of ForTenant's target and performs no target grant.
// A retained native credential must still be within its original verified
// lifetime; resolving it does not verify the request or spend a sender proof again.
// Native Identity-preserving wrappers retain this lifetime in sealed state.
// Resource credentials require the original verified value; their source-only
// provenance is deliberately not native IAM permission authority.
func (a *Client) ResolveTenantActor(ctx context.Context, verified auth.Verified) (iam.TenantActor, error) {
	return a.scope.engine.ResolveTenantActor(ctx, verified)
}

// ResolveTenantActor returns verified, live source-account ownership
// (Client.ResolveTenantActor).
func (t *TenantClient) ResolveTenantActor(ctx context.Context, verified auth.Verified) (iam.TenantActor, error) {
	return t.scope.engine.ResolveTenantActor(ctx, verified)
}

// TenantFromContext reports the account directory selected by AuthKit's trusted
// native tenant view or HTTP dispatch. Host callbacks use it to select their
// policy for that exact operation target. It is not the caller's identity and
// grants no permission. An unscoped context returns false.
func TenantFromContext(ctx context.Context) (iam.TenantID, bool) {
	return tenancy.From(ctx)
}

func (s *clientScope) tenantIDValue() iam.TenantID {
	if !s.tenantID.IsZero() {
		return s.tenantID
	}
	return s.engine.DefaultTenantID()
}

func (s *clientScope) logger() *slog.Logger { return s.deps.Logger }

func (s *clientScope) operationContext(ctx context.Context) context.Context {
	id := s.tenantID
	if id.IsZero() {
		if _, ok := tenancy.From(ctx); ok {
			return ctx
		}
		id = s.engine.DefaultTenantID()
	}
	if !id.IsZero() {
		return engine.WithTenant(ctx, id)
	}
	return ctx
}

// groupContext is operationContext for the host's group reads and lifecycle:
// a tenant view's see only its tenant's groups (and root).
func (s *clientScope) groupContext(ctx context.Context) context.Context {
	ctx = s.operationContext(ctx)
	if !s.tenantID.IsZero() {
		ctx = engine.WithTenantView(ctx, s.tenantID)
	}
	return ctx
}

// requestContext selects once, outside the mount's proof-consuming guards.
func (s *clientScope) requestContext(r *http.Request) (context.Context, error) {
	ctx := s.operationContext(r.Context())
	if s.deps.RequestTenant == nil {
		return ctx, nil
	}
	id, err := s.deps.RequestTenant(r)
	if err == nil && !id.IsZero() {
		if !s.tenantID.IsZero() && id != s.tenantID {
			err = iam.ErrTenantMismatch
		} else if err = s.engine.SelectTenant(ctx, id); err == nil {
			ctx = engine.WithTenant(ctx, id)
		}
	}
	switch {
	case errors.Is(err, iam.ErrTenantNotFound), errors.Is(err, iam.ErrSingleTenant):
		err = errmodel.E(errmodel.CodeNotFound)
	case errors.Is(err, iam.ErrTenantMismatch), errors.Is(err, auth.ErrForbidden):
		err = errmodel.E(errmodel.CodeForbidden)
	}
	return ctx, err
}

func (s *clientScope) handler() http.Handler {
	if s.mount == nil {
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := s.requestContext(r)
		if err != nil {
			iam.WriteError(w, err)
			return
		}
		s.mount.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *clientScope) mountMux(mux *http.ServeMux) (err error) {
	if s.mount == nil {
		return errors.New("authkit: HTTP is not configured; set Config.HTTP")
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("authkit: mount: %v", p)
		}
	}()
	h := s.handler()
	for _, route := range s.mount.Routes() {
		if route.Method != http.MethodHead {
			mux.Handle(route.Pattern(), h)
		}
	}
	return nil
}

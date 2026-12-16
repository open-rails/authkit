package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/tenancy"
	"github.com/open-rails/authkit/naming"
	"github.com/open-rails/authkit/verify"
)

// WithTenant is used only by the native tenant view and trusted HTTP dispatch.
// It selects a target; it never establishes a caller's authority over it.
func WithTenant(ctx context.Context, id iam.TenantID) context.Context {
	return tenancy.With(ctx, id)
}

// WithTenantView is WithTenant for a tenant view's group reads and
// lifecycle: they see only id's groups (and root).
func WithTenantView(ctx context.Context, id iam.TenantID) context.Context {
	return tenancy.WithView(ctx, id)
}

// inView reports whether a group (its persona and tenant) is visible from
// ctx: outside a tenant view every group is; in one, its tenant's and root.
func inView(ctx context.Context, persona iam.Persona, tenant iam.TenantID) bool {
	view, ok := tenancy.View(ctx)
	return !ok || persona == iam.RootPersona() || tenant == view
}

// viewTenantText is the tenant view's id as query text, "" outside one.
func viewTenantText(ctx context.Context) string {
	if view, ok := tenancy.View(ctx); ok {
		return view.String()
	}
	return ""
}

func (s *Engine) tenantID(ctx context.Context) (iam.TenantID, error) {
	if id, ok := tenancy.From(ctx); ok {
		if id.IsZero() {
			return id, iam.ErrTenantRequired
		}
		if err := s.singleTenant(id); err != nil {
			return iam.TenantID{}, err
		}
		return id, nil
	}
	if s.cfg.DefaultTenantID.IsZero() {
		return iam.TenantID{}, iam.ErrTenantRequired
	}
	return s.cfg.DefaultTenantID, nil
}

func (s *Engine) tenantKey(ctx context.Context) string {
	id, _ := s.tenantID(ctx)
	return id.String()
}

// AccountScope is the fixed account directory selected by trusted dispatch.
func (s *Engine) AccountScope(ctx context.Context) (iam.GroupRef, error) {
	id, err := s.tenantID(ctx)
	if err != nil {
		return iam.GroupRef{}, err
	}
	return iam.GroupByID(id.String()), nil
}

// requireTenantUser is a target lookup, never a source-authority lookup. Once
// checked, immutable account ownership makes ID-only child-row reads safe.
func (s *Engine) requireTenantUser(ctx context.Context, q *db.Queries, userID string) error {
	if _, err := s.tenantID(ctx); err != nil {
		return err
	}
	if !isUUID(userID) {
		return iam.ErrUserNotFound
	}
	if err := s.requirePG(); err != nil {
		return err
	}
	_, err := q.TenantUserByID(ctx, db.TenantUserByIDParams{TenantID: s.tenantKey(ctx), ID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrUserNotFound
	}
	return err
}

// credentialTenant checks source ownership independently of a request's
// target. Only the explicit deployment default may adopt a claimless token.
func (s *Engine) credentialTenant(ctx context.Context, q *db.Queries, userID, claim string) (iam.TenantID, error) {
	owner, err := q.AccountTenant(ctx, userID)
	if err != nil {
		return iam.TenantID{}, err
	}
	return s.ownedTenant(owner, claim)
}

// ownedTenant is credentialTenant's check of owner, the account's tenant as
// read; "" is no live account (pgx.ErrNoRows).
func (s *Engine) ownedTenant(owner, claim string) (iam.TenantID, error) {
	if owner == "" {
		return iam.TenantID{}, pgx.ErrNoRows
	}
	actual, err := iam.ParseTenantID(owner)
	if err != nil {
		return iam.TenantID{}, err
	}
	claimed := s.cfg.DefaultTenantID
	if claim != "" {
		claimed, err = iam.ParseTenantID(claim)
		if err != nil {
			return iam.TenantID{}, iam.ErrTenantMismatch
		}
	}
	if claimed.IsZero() || claimed != actual {
		return iam.TenantID{}, iam.ErrTenantMismatch
	}
	return actual, nil
}

func (s *Engine) Tenant(ctx context.Context, id iam.TenantID) (iam.Tenant, error) {
	if id.IsZero() {
		return iam.Tenant{}, iam.ErrTenantRequired
	}
	if err := s.requirePG(); err != nil {
		return iam.Tenant{}, err
	}
	return tenantRow(s.q.TenantByID(ctx, id.String()))
}

// CreateTenant is idempotent for the same ID and name; the same ID under
// another name is iam.ErrTenantConflict. A single-tenant deployment's one
// tenant is Migrate's: only that ID passes, as matching provisioning does.
func (s *Engine) CreateTenant(ctx context.Context, tenant iam.Tenant) error {
	if tenant.ID.IsZero() {
		return iam.ErrTenantRequired
	}
	if s.cfg.Tenancy == config.TenancySingle && tenant.ID != s.cfg.DefaultTenantID {
		return fmt.Errorf("authkit: CreateTenant: this deployment is single-tenant; set Config.Tenancy to TenancyMulti for more tenants: %w", iam.ErrSingleTenant)
	}
	slug := iam.NormalizeTenantSlug(tenant.Slug)
	if err := iam.ValidateTenantSlug(slug); err != nil {
		return err
	}
	if err := s.requirePG(); err != nil {
		return err
	}
	err := s.withAuthorityMutation(ctx, iam.SystemIdentity(), func(st *permissionGroupStore) error {
		return s.createTenantIn(ctx, st, tenant.ID, slug)
	})
	return tenantNameError(err)
}

// createTenantIn creates tenant id named slug, with its canonical group, in
// an authority transaction.
func (s *Engine) createTenantIn(ctx context.Context, st *permissionGroupStore, id iam.TenantID, slug string) error {
	row, err := db.New(st.q).TenantCreate(ctx, db.TenantCreateParams{ID: id.String(), Slug: slug})
	if err != nil {
		return err
	}
	if row.Slug != slug {
		return iam.ErrTenantConflict
	}
	g, err := st.groupByID(ctx, id.String())
	if err == nil {
		if g.Persona != iam.TenantPersona() || g.TenantID != id {
			return iam.ErrGroupConflict
		}
		return nil
	}
	if !errors.Is(err, iam.ErrGroupNotFound) {
		return err
	}
	_, err = st.CreateGroup(ctx, id.String(), iam.TenantPersona(), id)
	return err
}

// RenameTenant gives a tenant a new name. The old name forwards to it for
// naming.FormerNameReservation and blocks other claims; a name the tenant held before
// is taken back.
func (s *Engine) RenameTenant(ctx context.Context, id iam.TenantID, slug string) (iam.Tenant, error) {
	if id.IsZero() {
		return iam.Tenant{}, iam.ErrTenantRequired
	}
	slug = iam.NormalizeTenantSlug(slug)
	if err := iam.ValidateTenantSlug(slug); err != nil {
		return iam.Tenant{}, err
	}
	if err := s.requirePG(); err != nil {
		return iam.Tenant{}, err
	}
	// Acquire the schema-scoped slug advisory locks in sorted order BEFORE
	// locking the tenants row, matching CreateTenant -> guard_tenant_name()'s
	// lock order (slug locks -> tenants row) so concurrent creates/renames
	// cannot deadlock. If another rename changed the tenant's slug between
	// the initial read and LockTenantForRename, roll back and retry with the
	// fresh slug.
	for range 5 {
		existing, err := s.q.TenantByID(ctx, id.String())
		if err != nil || existing.Slug == slug {
			return tenantRow(existing, err)
		}
		tx, err := s.pg.Begin(ctx)
		if err != nil {
			return iam.Tenant{}, err
		}
		q := db.New(tx)
		first, second := existing.Slug, slug
		if first > second {
			first, second = second, first
		}
		if err := q.LockTenantSlug(ctx, first); err != nil {
			_ = tx.Rollback(ctx)
			return iam.Tenant{}, err
		}
		if err := q.LockTenantSlug(ctx, second); err != nil {
			_ = tx.Rollback(ctx)
			return iam.Tenant{}, err
		}
		current, err := q.LockTenantForRename(ctx, id.String())
		if err != nil || current.Slug == slug {
			_ = tx.Rollback(ctx)
			return tenantRow(current, err)
		}
		if current.Slug != existing.Slug {
			_ = tx.Rollback(ctx)
			continue
		}
		renamed, err := q.RenameTenant(ctx, db.RenameTenantParams{ID: id.String(), Slug: slug})
		if err != nil {
			_ = tx.Rollback(ctx)
			return iam.Tenant{}, tenantNameError(err)
		}
		err = q.InsertTenantSlugAlias(ctx, db.InsertTenantSlugAliasParams{
			Slug: current.Slug, TenantID: id.String(),
			RetentionSeconds: naming.FormerNameReservation.Seconds(),
		})
		if err != nil {
			_ = tx.Rollback(ctx)
			return iam.Tenant{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return iam.Tenant{}, err
		}
		return tenantRow(renamed, nil)
	}
	return iam.Tenant{}, iam.ErrTenantConflict
}

// ResolveTenant finds the tenant a live name or an unexpired former name
// belongs to. The returned Slug is its current name.
func (s *Engine) ResolveTenant(ctx context.Context, slug string) (iam.Tenant, error) {
	slug = iam.NormalizeTenantSlug(slug)
	if err := iam.ValidateTenantSlug(slug); err != nil {
		return iam.Tenant{}, iam.ErrTenantNotFound
	}
	if err := s.requirePG(); err != nil {
		return iam.Tenant{}, err
	}
	return tenantRow(s.q.TenantBySlugOrAlias(ctx, slug))
}

func tenantRow(row db.Tenant, err error) (iam.Tenant, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.Tenant{}, iam.ErrTenantNotFound
	}
	if err != nil {
		return iam.Tenant{}, err
	}
	id, err := iam.ParseTenantID(row.ID)
	if err != nil {
		return iam.Tenant{}, err
	}
	return iam.Tenant{ID: id, Slug: row.Slug, SlugChangedAt: row.SlugChangedAt, CreatedAt: row.CreatedAt}, nil
}

// tenantNameError maps the live-name index and the former-name guard to one
// refusal.
func tenantNameError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		(pgErr.ConstraintName == "tenants_slug_key" || pgErr.ConstraintName == "tenant_slug_aliases_pkey") {
		return fmt.Errorf("%w: %w", iam.ErrTenantNameTaken, err)
	}
	return err
}

type tenantActorClaim struct {
	userID        string
	claimedTenant string
	session       iam.SessionRef
	validUntil    time.Time
	fromResource  bool
}

func (s *Engine) extractTenantActorClaim(verified auth.Verified) (tenantActorClaim, error) {
	if resource, ok := verified.(resourceVerified); ok && resource.access.Application == nil {
		cl := resource.access.Claims
		if cl.Kind != verify.TokenUser || cl.Issuer != s.cfg.Issuer {
			return tenantActorClaim{}, auth.ErrForbidden
		}
		return tenantActorClaim{
			userID:        cl.Subject,
			claimedTenant: cl.TenantID,
			session:       iam.SessionRef{SessionID: cl.SessionID, DeviceKeyID: cl.DeviceKeyID},
			validUntil:    cl.ValidUntil,
			fromResource:  true,
		}, nil
	}
	id := verified.Identity()
	state, ok := iam.StateOf(id)
	if !ok || !state.IsUser() || id.SubjectKind != auth.SubjectUser ||
		(id.Issuer != s.cfg.Issuer && !slices.Contains(s.cfg.AccountIssuers, id.Issuer)) {
		return tenantActorClaim{}, auth.ErrForbidden
	}
	session, _ := state.Session()
	claimed := ""
	if tid := state.TenantID(); !tid.IsZero() {
		claimed = tid.String()
	}
	return tenantActorClaim{
		userID:        state.ID(),
		claimedTenant: claimed,
		session:       session,
		validUntil:    state.ValidUntil(),
	}, nil
}

// ResolveTenantActor resolves the live source account, independently of the
// request's target tenant and without creating a target account for operators.
func (s *Engine) ResolveTenantActor(ctx context.Context, verified auth.Verified) (iam.TenantActor, error) {
	if verified == nil {
		return iam.TenantActor{}, auth.ErrUnauthenticated
	}
	if err := s.requirePG(); err != nil {
		return iam.TenantActor{}, err
	}
	claim, err := s.extractTenantActorClaim(verified)
	if err != nil {
		return iam.TenantActor{}, err
	}
	if !claim.validUntil.IsZero() && time.Now().After(claim.validUntil) {
		return iam.TenantActor{}, errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired)
	}
	if !claim.fromResource && (!isUUID(claim.userID) || malformedSession(claim.session)) {
		return iam.TenantActor{}, auth.ErrUnauthenticated
	}
	ownerText, usable, live, err := accountLive(ctx, s.pg, claim.userID, claim.session)
	if err != nil {
		return iam.TenantActor{}, err
	}
	if claim.fromResource {
		owner, err := s.ownedTenant(ownerText, claim.claimedTenant)
		if err != nil {
			return iam.TenantActor{}, err
		}
		if !usable || !live {
			return iam.TenantActor{}, auth.ErrUnauthenticated
		}
		return iam.TenantActor{AccountID: claim.userID, TenantID: owner}, nil
	}
	if !usable || !live {
		return iam.TenantActor{}, auth.ErrUnauthenticated
	}
	owner, err := s.ownedTenant(ownerText, claim.claimedTenant)
	if errors.Is(err, iam.ErrTenantMismatch) {
		return iam.TenantActor{}, auth.ErrForbidden
	}
	if err != nil {
		return iam.TenantActor{}, err
	}
	return iam.TenantActor{AccountID: claim.userID, TenantID: owner}, nil
}

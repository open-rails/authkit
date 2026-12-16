package engine

// Shared authority helper (#399). Every checked mutation resolves its group
// and identity here, inside the authority transaction, and applies:
//
//	IDENTITY  the identity is valid and live (every kind, every call)
//	CAP       the identity covers a capability permission in the target group
//	COVER     the identity covers every permission a role confers (no escalation)
//	ACCT      CAP on the root group, outranking the target account on root and
//	          covering its grants in each of its groups
//
// The system skips every rule and never an invariant (last owner, MFA).
// Root is the widest scope: an identity's roles on root count in every group, but
// root's own `root:` permissions count only on root (rbac.Schema.ResolveGrants).

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/rbac"
)

// groupTarget is a GroupRef resolved to a live group. Persona is the stored
// persona; capability permissions derive from it, never from the caller.
type groupTarget struct {
	ID       string
	Persona  iam.Persona
	TenantID iam.TenantID
}

// resolveGroup resolves ref to a live group through st (call it inside the
// authority transaction): by id, or the root group, whose id is cached.
func (s *Engine) resolveGroup(ctx context.Context, st *permissionGroupStore, ref iam.GroupRef) (groupTarget, error) {
	switch {
	case ref.IsRoot():
		id, err := s.rootGroup(ctx, st)
		return groupTarget{ID: id, Persona: iam.RootPersona()}, err
	case !isUUID(ref.ID()):
		return groupTarget{}, iam.ErrGroupNotFound
	}
	if persona, tenantText, found, ok := st.memo.Group(ref.ID()); ok {
		if !found {
			return groupTarget{}, iam.ErrGroupNotFound
		}
		var tenant iam.TenantID
		if tenantText != "" {
			tenant, _ = iam.ParseTenantID(tenantText)
		}
		return groupTarget{ID: ref.ID(), Persona: ident.Persona(persona), TenantID: tenant}, nil
	}
	g, err := db.New(st.q).AuthorityGroup(ctx, ref.ID())
	if errors.Is(err, pgx.ErrNoRows) {
		st.memo.SetGroup(ref.ID(), "", "", false)
		return groupTarget{}, iam.ErrGroupNotFound
	}
	if err != nil {
		return groupTarget{}, err
	}
	target := groupTargetOf(g)
	tenantText := ""
	if !target.TenantID.IsZero() {
		tenantText = target.TenantID.String()
	}
	st.memo.SetGroup(target.ID, target.Persona.String(), tenantText, true)
	return target, nil
}

// viewGroup is resolveGroup for a host's group read: in a tenant view,
// another tenant's group is ErrGroupNotFound.
func (s *Engine) viewGroup(ctx context.Context, st *permissionGroupStore, ref iam.GroupRef) (groupTarget, error) {
	g, err := s.resolveGroup(ctx, st, ref)
	if err == nil && !inView(ctx, g.Persona, g.TenantID) {
		return groupTarget{}, iam.ErrGroupNotFound
	}
	return g, err
}

func groupTargetOf(g db.PermissionGroup) groupTarget {
	var tenant iam.TenantID
	if g.TenantID != nil {
		tenant, _ = iam.ParseTenantID(*g.TenantID)
	}
	return groupTarget{ID: g.ID, Persona: ident.Persona(g.Persona), TenantID: tenant}
}

func inheritsGroup(target, source groupTarget) bool {
	return source.ID == target.ID || source.Persona == iam.RootPersona() ||
		source.Persona == iam.TenantPersona() && target.Persona != iam.RootPersona() &&
			!source.TenantID.IsZero() && source.TenantID == target.TenantID
}

// rootGroup returns the root group id, cached once read. A root created here
// is not cached: the enclosing transaction may still roll back.
func (s *Engine) rootGroup(ctx context.Context, st *permissionGroupStore) (string, error) {
	if id, _ := s.rootGroupID.Load().(string); id != "" {
		return id, nil
	}
	id, err := st.RootGroupID(ctx)
	if errors.Is(err, iam.ErrGroupNotFound) {
		return st.ensureRootGroup(ctx)
	}
	if err != nil {
		return "", err
	}
	s.rootGroupID.Store(id)
	return id, nil
}

// withGroupMutation runs apply in one authority transaction (advisory lock,
// ReadCommitted, credential re-check before commit) with ref resolved and its
// row locked.
func (s *Engine) withGroupMutation(ctx context.Context, a auth.Identity, ref iam.GroupRef, apply func(st *permissionGroupStore, g groupTarget) error) error {
	return s.withGroupMutationIn(ctx, a, nil, ref, apply)
}

// withGroupMutationIn is withGroupMutation inside host, the host's own
// transaction, when set (withAuthorityMutationIn).
func (s *Engine) withGroupMutationIn(ctx context.Context, a auth.Identity, host pgx.Tx, ref iam.GroupRef, apply func(st *permissionGroupStore, g groupTarget) error) error {
	return s.withAuthorityMutationIn(ctx, a, host, func(st *permissionGroupStore) error {
		g, err := s.viewGroup(ctx, st, ref)
		if err != nil {
			return err
		}
		if err := lockPermissionGroup(ctx, st.q, g.ID); err != nil {
			return err
		}
		return apply(st, g)
	})
}

// authority is an identity's live authority in one group.
type authority struct {
	who             auth.Identity
	system          bool
	grants          []string // base grants in the group; none when bound elsewhere
	credentialGroup string   // actual controlling group for a machine credential
}

// covers is the effective-coverage check: the base grants cover p and every
// ceiling permits it. The system covers everything.
func (a authority) covers(p iam.Perm) bool {
	return a.system || rbac.Covers(a.grants, p) && stateOf(a.who).CeilingCovers(p)
}

func (a authority) coversAll(grants []string) bool {
	for _, g := range grants {
		if !a.covers(ident.Perm(g)) {
			return false
		}
	}
	return true
}

// requireCap is rule CAP.
func (a authority) requireCap(p iam.Perm) error {
	if !a.covers(p) {
		return iam.ErrInsufficientAuthority
	}
	return nil
}

// requireCover is rule COVER over explicit grants.
func (a authority) requireCover(grants []string) error {
	if !a.coversAll(grants) {
		return iam.ErrRoleAssignmentEscalation
	}
	return nil
}

// requireActor refuses the zero Identity before any work.
func requireIdentity(a auth.Identity) error {
	if _, ok := iam.StateOf(a); !ok {
		return iam.ErrInsufficientAuthority
	}
	return nil
}

// identityAuthority resolves a's live authority in g (rule IDENTITY). A zero, deleted,
// banned, revoked, expired or disabled identity is
// ErrInsufficientAuthority; one whose bound session or device key is revoked
// (Identity.InSession) is ErrSessionRevoked. An identity bound to another group
// resolves with no grants.
func (s *Engine) identityAuthority(ctx context.Context, st *permissionGroupStore, a auth.Identity, g groupTarget) (authority, error) {
	cs, ok := iam.StateOf(a)
	if !ok {
		return authority{}, iam.ErrInsufficientAuthority
	}
	out := authority{who: a}
	session, _ := cs.Session()
	switch {
	case cs.IsSystem():
		out.system = true
		return out, nil
	case cs.Group() != "" && cs.Group() != g.ID:
		return out, nil // pinned to another group
	case cs.IsAPIKey():
		return s.apiKeyAuthority(ctx, st, out, cs.ID(), g)
	case cs.IsPersonalAccessToken():
		return s.personalTokenAuthority(ctx, st, out, cs.ID(), g)
	case cs.IsApplication():
		return s.applicationAuthority(ctx, st, out, cs.ID(), g)
	case cs.IsUser():
		return s.userAuthority(ctx, st, out, cs.ID(), session, g)
	}
	return authority{}, iam.ErrInsufficientAuthority
}

// userAuthority is a usable user's grants in g, refused when the sign-in the
// identity is bound to no longer stands.
func (s *Engine) userAuthority(ctx context.Context, st *permissionGroupStore, out authority, userID string, session iam.SessionRef, g groupTarget) (authority, error) {
	state, _ := iam.StateOf(out.who)
	var usable, signedIn bool
	var err error
	if !state.TenantID().IsZero() || !session.IsZero() {
		var owner string
		if check, ok := st.memo.Session(userID, session.SessionID, session.DeviceKeyID); ok {
			owner, usable, signedIn = check.TenantID, check.Usable, check.SignedIn
		} else {
			check, err = accountLiveCheck(ctx, st.q, userID, session)
			if err == nil {
				owner, usable, signedIn = check.TenantID, check.Usable, check.SignedIn
				st.memo.SetSession(check)
			}
		}
		if err == nil {
			_, err = s.ownedTenant(owner, state.TenantID().String())
		}
		if err != nil {
			if errors.Is(err, iam.ErrTenantMismatch) || errors.Is(err, pgx.ErrNoRows) {
				if !session.IsZero() {
					return authority{}, iam.ErrSessionRevoked
				}
				return authority{}, iam.ErrInsufficientAuthority
			}
			return authority{}, err
		}
	} else {
		usable, signedIn, err = userLive(ctx, st.q, userID, session)
	}
	switch {
	case err != nil:
		return authority{}, err
	case !signedIn:
		return authority{}, iam.ErrSessionRevoked
	case !usable:
		return authority{}, iam.ErrInsufficientAuthority
	}
	out.grants, err = s.subjectGrants(ctx, st, iam.UserSubject(userID), g.ID)
	if err == nil {
		err = s.requireUserMFAEnrollmentMemo(ctx, st.q, st.memo, userID, out.grants)
	}
	return out, err
}

// applicationAuthority resolves an enabled application in a live controlling
// group. Its authority is bound to that group.
func (s *Engine) applicationAuthority(ctx context.Context, st *permissionGroupStore, out authority, appID string, g groupTarget) (authority, error) {
	if !isUUID(appID) {
		return authority{}, iam.ErrInsufficientAuthority
	}
	control, err := db.New(st.q).AuthorityApplicationGroup(ctx, appID)
	if errors.Is(err, pgx.ErrNoRows) {
		return authority{}, iam.ErrInsufficientAuthority
	}
	if err != nil {
		return out, err
	}
	controller, err := s.resolveGroup(ctx, st, iam.GroupByID(control))
	if err != nil {
		return out, err
	}
	if !inheritsGroup(g, controller) {
		return out, nil
	}
	out.credentialGroup = control
	out.grants, err = s.subjectGrants(ctx, st, iam.RemoteApplicationSubject(appID), g.ID)
	return out.withoutMFAGrants(s), err
}

// withoutMFAGrants drops the grants of a machine identity (an API key or an
// application) that reach a permission needing MFA: it can present no second
// factor, whatever path handed it the role.
func (a authority) withoutMFAGrants(s *Engine) authority {
	if s.TwoFactorEnabled() && s.groupSchemaOrDefault().RequiresMFA(a.grants) {
		a.grants = nil
	}
	return a
}

// apiKeyAuthority resolves a live key of a live creator: the permissions of
// its role, bound to its group.
func (s *Engine) apiKeyAuthority(ctx context.Context, st *permissionGroupStore, out authority, keyID string, g groupTarget) (authority, error) {
	if !isUUID(keyID) {
		return authority{}, iam.ErrInsufficientAuthority
	}
	key, err := db.New(st.q).AuthorityAPIKeyRole(ctx, db.AuthorityAPIKeyRoleParams{ID: keyID, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return authority{}, iam.ErrInsufficientAuthority
	}
	if err != nil {
		return out, err
	}
	controller, err := s.resolveGroup(ctx, st, iam.GroupByID(key.PermissionGroupID))
	if err != nil {
		return out, err
	}
	if !inheritsGroup(g, controller) {
		return out, nil
	}
	out.credentialGroup = controller.ID
	out.grants = s.groupSchemaOrDefault().ResolveGrants(g.ID, []rbac.Assignment{{PermissionGroupID: controller.ID, Persona: controller.Persona, Role: ident.RoleText(key.Role), Custom: key.CustomPermissions}})
	return out.withoutMFAGrants(s), nil
}

// subjectGrants is the subject's walk-up union of grants in gid.
func (s *Engine) subjectGrants(ctx context.Context, st *permissionGroupStore, subject iam.Subject, gid string) ([]string, error) {
	return st.GrantsOnGroup(ctx, s.groupSchemaOrDefault(), subject, gid)
}

// requireRoleCover is rule COVER for a role in g.
func (s *Engine) requireRoleCover(ctx context.Context, st *permissionGroupStore, a authority, g groupTarget, role iam.Role) error {
	if a.system {
		return nil
	}
	grants, err := s.roleGrants(ctx, st.q, g, role)
	if err != nil {
		return err
	}
	return a.requireCover(grants)
}

// requireHeldRoleCover is rule COVER for the role of a credential being taken
// back. A role this app's catalog no longer declares confers nothing, so it
// needs no cover. A member's role: requireMemberRoleCover.
func (s *Engine) requireHeldRoleCover(ctx context.Context, st *permissionGroupStore, a authority, g groupTarget, role iam.Role) error {
	if err := s.requireRoleCover(ctx, st, a, g, role); err != nil && !errors.Is(err, iam.ErrRoleNotAssignable) {
		return err
	}
	return nil
}

// requireRoleGrant is CAP(capability) plus COVER(role) in g: what assigning,
// revoking or issuing a credential for role through capability requires.
func (s *Engine) requireRoleGrant(ctx context.Context, st *permissionGroupStore, a auth.Identity, g groupTarget, capability iam.Perm, role iam.Role) error {
	auth, err := s.identityAuthority(ctx, st, a, g)
	if err != nil {
		return err
	}
	if err := auth.requireCap(capability); err != nil {
		return err
	}
	return s.requireRoleCover(ctx, st, auth, g, role)
}

// requireAccount is rule ACCT(p) over targetUserID: CAP(p) on the root group,
// and, in root and in every group where the target holds a role, coverage of
// the target's effective grants there (else ErrAccountAuthorityEscalation), so
// site moderation never outranks a group role the identity does not itself hold.
// On root the identity must also outrank a target holding root grants: a peer,
// whose grants cover the identity's, is refused unless peers is set, so staff
// never ban, delete or edit each other; demoting comes first. Callers apply
// their self-targeting rule first.
func (s *Engine) requireAccount(ctx context.Context, st *permissionGroupStore, a auth.Identity, targetUserID string, p iam.Perm, peers bool) error {
	if err := requireIdentity(a); err != nil || stateOf(a).IsSystem() {
		return err
	}
	rootAuth, root, err := s.accountCap(ctx, st, a, p)
	if err != nil {
		return err
	}
	rootID := root.ID
	held, err := db.New(st.q).AuthorityUserGroups(ctx, db.AuthorityUserGroupsParams{UserID: targetUserID, RootID: rootID})
	if err != nil {
		return err
	}
	groups := []groupTarget{root}
	for _, g := range held {
		groups = append(groups, groupTargetOf(g))
	}
	for _, g := range groups {
		groupAuth := rootAuth
		if g.ID != rootID {
			if groupAuth, err = s.identityAuthority(ctx, st, a, g); err != nil {
				return err
			}
		}
		target, err := s.subjectGrants(ctx, st, iam.UserSubject(targetUserID), g.ID)
		if err != nil {
			return err
		}
		if !groupAuth.coversAll(target) {
			return iam.ErrAccountAuthorityEscalation
		}
		if (g.ID == rootID || g.Persona == iam.TenantPersona()) && !peers && len(target) > 0 && rbac.CoversAll(target, groupAuth.grants) {
			return iam.ErrAccountAuthorityEscalation // a peer
		}
	}
	return nil
}

// accountCap is rule CAP(p) for account administration, which a root:users:
// permission also grants as its tenant:users: twin on the canonical tenant
// group. It returns the caller's root authority and the root group. Root grants
// are checked apart from tenant authority, so a tenant owner never takes over a
// global operator's account.
func (s *Engine) accountCap(ctx context.Context, st *permissionGroupStore, a auth.Identity, p iam.Perm) (authority, groupTarget, error) {
	rootID, err := s.rootGroup(ctx, st)
	if err != nil {
		return authority{}, groupTarget{}, err
	}
	root := groupTarget{ID: rootID, Persona: iam.RootPersona()}
	rootAuth, err := s.identityAuthority(ctx, st, a, root)
	if err != nil || rootAuth.covers(p) {
		return rootAuth, root, err
	}
	if !strings.HasPrefix(p.String(), "root:users:") {
		return authority{}, root, iam.ErrInsufficientAuthority
	}
	tenant, err := s.tenantID(ctx)
	if err != nil {
		return authority{}, root, err
	}
	target, err := s.resolveGroup(ctx, st, iam.GroupByID(tenant.String()))
	if err != nil {
		return authority{}, root, err
	}
	if target.Persona != iam.TenantPersona() {
		return authority{}, root, iam.ErrInsufficientAuthority
	}
	tenantAuth, err := s.identityAuthority(ctx, st, a, target)
	if err != nil {
		return authority{}, root, err
	}
	if err := tenantAuth.requireCap(ident.Perm("tenant:" + strings.TrimPrefix(p.String(), "root:"))); err != nil {
		return authority{}, root, err
	}
	return rootAuth, root, nil
}

// savepoint runs fn so that its failure rolls back only its own writes,
// leaving the enclosing transaction usable for the next batch item. The store
// must be over a transaction; pgx's nested transaction is the savepoint.
func (st *permissionGroupStore) savepoint(ctx context.Context, fn func() error) error {
	tx, ok := st.q.(pgx.Tx)
	if !ok {
		return errors.New("authkit: savepoint outside a transaction")
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		if rerr := sp.Rollback(ctx); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	return sp.Commit(ctx)
}

// isUUID reports whether s is a hyphenated uuid (any case), so a malformed id
// never reaches a ::uuid cast.
func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil && len(s) == 36
}

// canonicalUUID is s as the lower-case hyphenated uuid PostgreSQL returns; ok
// is false for anything else. Ids are compared only in this form, so a
// differently cased id never slips past a self rule (N6).
func canonicalUUID(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if !isUUID(s) {
		return "", false
	}
	return strings.ToLower(s), true
}

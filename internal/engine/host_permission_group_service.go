package engine

// Permission groups: the compiled role schema, the root singleton and live
// permission checks.

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/rbac"
	"github.com/open-rails/authkit/internal/reqmemo"
)

// PermissionGroupSchema returns the compiled Config.Roles.
func (s *Engine) PermissionGroupSchema() *rbac.Schema {
	return s.groupSchemaOrDefault()
}

var rootOnlySchema = rbac.Default()

func (s *Engine) groupSchemaOrDefault() *rbac.Schema {
	if s.groupSchema != nil {
		return s.groupSchema
	}
	return rootOnlySchema
}

// KnownPermission reports whether perm is registered in a persona catalog.
func (s *Engine) KnownPermission(perm iam.Perm) bool {
	return s.groupSchemaOrDefault().KnownPermission(perm)
}

// groupStore binds a PermissionGroupStore to the engine's schema-bound pool
// handle, so unqualified SQL resolves to the configured namespace (authkit #69).
func (s *Engine) groupStore() *permissionGroupStore {
	return s.groupStoreFor(s.pg)
}

// readGroupStore binds a read-only PermissionGroupStore to the read pool.
// It carries no event emitter so mutations through it fail loudly.
func (s *Engine) readGroupStore() *permissionGroupStore {
	st := newPermissionGroupStore(s.readPool())
	st.now = s.namingNow
	return st
}

// groupStoreFor is a store over q that records its events in q, the change's
// transaction; set identity to the one making the change.
func (s *Engine) groupStoreFor(q db.DBTX) *permissionGroupStore {
	st := newPermissionGroupStore(q)
	st.now = s.namingNow
	st.emit = func(ctx context.Context, a auth.Identity, events ...iam.Event) error {
		return s.emitEvents(ctx, q, a, events...)
	}
	st.applicationRole = func(ctx context.Context, appID, groupID string) (bool, error) {
		return s.credentialUseStands(ctx, st, "group_remote_application_roles", appID, groupID)
	}
	return st
}

// initializeGroups installs the root singleton. It never assigns users roles
// or restores revoked authority. The shared authority lock and transaction
// keep concurrent construction atomic.
func (s *Engine) initializeGroups(ctx context.Context) error {
	if s.pg == nil {
		return nil
	}
	if err := s.withAuthorityMutation(ctx, auth.Identity{}, func(st *permissionGroupStore) error {
		_, err := st.ensureRootGroup(ctx)
		return err
	}); err != nil {
		return fmt.Errorf("authkit: initialize permission groups (apply migrations before New): %w", err)
	}
	s.logRBACDrift(ctx)
	return nil
}

func (s *Engine) logRBACDrift(ctx context.Context) {
	if report, err := s.driftReport(ctx); err == nil && report.Total() > 0 {
		s.log.Warn("authkit: rbac drift detected",
			"group_user_roles", report.GroupUserRoles,
			"api_keys", report.APIKeys,
		)
	}
}

// ensureRootGroup creates the singleton root group if absent (idempotent) and
// returns its internal id. Concurrent cold boots race the singleton index; the
// loser adopts the winner's row instead of failing (#258).
func (s *Engine) ensureRootGroup(ctx context.Context) (string, error) {
	return s.groupStore().ensureRootGroup(ctx)
}

func (st *permissionGroupStore) ensureRootGroup(ctx context.Context) (string, error) {
	id, err := st.RootGroupID(ctx)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, iam.ErrGroupNotFound) {
		return "", err
	}
	// No row: a concurrent transaction created root. Root has no mutable name
	// claim.
	id, err = db.New(st.q).PermissionGroupEnsureRoot(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return st.RootGroupID(ctx)
	}
	return id, err
}

// Can reports whether a covers perm in the group ref addresses, live: a dead
// identity, an unknown group or an identity bound to another group is false, and an
// identity whose bound session was revoked is ErrSessionRevoked. The system is
// always true. An unregistered perm is ErrUnknownPermission.
func (s *Engine) Can(ctx context.Context, a auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return s.can(ctx, a, ref, perm, false)
}

// CanDirect preserves Can's credential checks but grants only assignments in
// the exact requested group. Root roles do not become authority in every app.
func (s *Engine) CanDirect(ctx context.Context, a auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	return s.can(ctx, a, ref, perm, true)
}

func (s *Engine) can(ctx context.Context, a auth.Identity, ref iam.GroupRef, perm iam.Perm, direct bool) (bool, error) {
	if !s.KnownPermission(perm) {
		return false, fmt.Errorf("%w: %q", iam.ErrUnknownPermission, perm)
	}
	if _, ok := iam.StateOf(a); !ok {
		return false, nil
	}
	if err := s.requirePG(); err != nil {
		return false, err
	}
	st := s.groupStore()
	st.memo = reqmemo.From(ctx)
	g, err := s.resolveGroup(ctx, st, ref)
	if errors.Is(err, iam.ErrGroupNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	auth, err := s.identityAuthority(ctx, st, a, g)
	if errors.Is(err, iam.ErrInsufficientAuthority) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !auth.covers(perm) {
		return false, nil
	}
	state, _ := iam.StateOf(a)
	if !direct || state.IsSystem() {
		return true, nil
	}
	if state.IsAPIKey() || state.IsPersonalAccessToken() {
		return auth.credentialGroup == g.ID, nil
	}
	var subject iam.Subject
	switch {
	case state.IsUser():
		subject = iam.UserSubject(state.ID())
	case state.IsApplication():
		subject = iam.RemoteApplicationSubject(state.ID())
	default:
		return false, nil
	}
	assignments, err := st.WalkAssignments(ctx, g.ID, subject)
	if err != nil {
		return false, err
	}
	local := assignments[:0]
	for _, assignment := range assignments {
		if assignment.PermissionGroupID == g.ID {
			local = append(local, assignment)
		}
	}
	return rbac.Covers(s.groupSchemaOrDefault().ResolveGrants(g.ID, local), perm), nil
}

// EffectivePermissions returns a's effective grant patterns per group id, for
// clients that gate UI on permission strings (glob-matching with
// iam.Perm.Covers). Globs are returned verbatim; a ceiling narrows them.
// Unknown and deleted groups and groups granting nothing are absent; a dead
// identity has none, and one whose bound session was revoked is
// ErrSessionRevoked. The system gets each persona's owner grant. A user's
// grants on many groups are read together, not group by group.
func (s *Engine) EffectivePermissions(ctx context.Context, a auth.Identity, refs []iam.GroupRef) (map[string][]iam.Perm, error) {
	out := map[string][]iam.Perm{}
	if _, ok := iam.StateOf(a); !ok || len(refs) == 0 {
		return out, nil
	}
	if err := s.requirePG(); err != nil {
		return nil, err
	}
	st := s.groupStore()
	st.memo = reqmemo.From(ctx)
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !ref.IsRoot() {
			if u, err := uuid.Parse(ref.ID()); err == nil {
				ids = append(ids, u.String())
			}
			continue
		}
		g, err := s.resolveGroup(ctx, st, ref)
		if errors.Is(err, iam.ErrGroupNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, g.ID)
	}
	if userID, ok := s.subjectUser(a); ok {
		session, _ := stateOf(a).Session()
		var usable, signedIn bool
		var err error
		if check, hit := st.memo.Session(userID, session.SessionID, session.DeviceKeyID); hit {
			usable, signedIn = check.Usable, check.SignedIn
		} else if st.memo != nil {
			var check reqmemo.SessionCheck
			check, err = accountLiveCheck(ctx, st.q, userID, session)
			if err == nil {
				usable, signedIn = check.Usable, check.SignedIn
				st.memo.SetSession(check)
			}
		} else {
			usable, signedIn, err = userLive(ctx, st.q, userID, session)
		}
		switch {
		case err != nil:
			return nil, err
		case !signedIn:
			return nil, iam.ErrSessionRevoked
		case !usable:
			return out, nil
		}
		subject := iam.UserSubject(userID)
		byGroup, err := st.GrantsOnGroups(ctx, s.groupSchemaOrDefault(), subject, ids)
		if err != nil {
			return nil, err
		}
		resolved := make([][]string, 0, len(byGroup))
		for _, grants := range byGroup {
			resolved = append(resolved, grants)
		}
		if err := s.requireUserMFAEnrollmentMemo(ctx, st.q, st.memo, userID, resolved...); err != nil {
			return nil, err
		}
		for gid, grants := range byGroup {
			if pin := stateOf(a).Group(); pin != "" && pin != gid {
				continue
			}
			if perms := s.effectiveGrants(authority{who: a, grants: grants}, groupTarget{ID: gid}); len(perms) > 0 {
				out[gid] = perms
			}
		}
		return out, nil
	}
	groups, err := st.groupsByID(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g.DeletedAt != nil {
			continue
		}
		t := groupTarget{ID: g.ID, Persona: g.Persona, TenantID: g.TenantID}
		auth, err := s.identityAuthority(ctx, st, a, t)
		if errors.Is(err, iam.ErrInsufficientAuthority) {
			return map[string][]iam.Perm{}, nil
		}
		if err != nil {
			return nil, err
		}
		if perms := s.effectiveGrants(auth, t); len(perms) > 0 {
			out[g.ID] = perms
		}
	}
	return out, nil
}

// subjectUser is the user whose grants a acts with.
func (s *Engine) subjectUser(a auth.Identity) (string, bool) {
	switch cs := stateOf(a); {
	case cs.IsUser():
		return cs.ID(), true
	}
	return "", false
}

// effectiveGrants is auth's grants narrowed by its ceiling: a grant the
// ceiling fully permits stays a pattern; otherwise only the catalog
// permissions it names that the ceiling permits remain.
func (s *Engine) effectiveGrants(auth authority, g groupTarget) []iam.Perm {
	if auth.system {
		return []iam.Perm{g.Persona.OwnerGrant()}
	}
	sch := s.groupSchemaOrDefault()
	var out []iam.Perm
	seen := map[iam.Perm]bool{}
	add := func(p iam.Perm) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, raw := range auth.grants {
		grant := ident.Perm(raw)
		if stateOf(auth.who).CeilingCovers(grant) {
			add(grant)
			continue
		}
		persona, _ := sch.Persona(grant.Persona())
		for _, perm := range persona.Permissions {
			if grant.Covers(perm) && stateOf(auth.who).CeilingCovers(perm) {
				add(perm)
			}
		}
	}
	return out
}

// refuseMFACredential: an API key cannot present a second factor, so it may
// not carry a role whose permissions need one.
func (s *Engine) refuseMFACredential(role iam.Role, grants []string) error {
	if s.TwoFactorEnabled() && s.groupSchemaOrDefault().RequiresMFA(grants) {
		return fmt.Errorf("role %q needs MFA, which an API key cannot provide: %w", role, iam.ErrRoleNotAssignable)
	}
	return nil
}

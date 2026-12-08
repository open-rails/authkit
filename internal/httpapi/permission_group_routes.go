package httpapi

// The group-management HTTP surface (group_routes.go) and the caller's own
// groups and permissions. Every group route resolves :group_id, refuses a
// group whose persona lacks the route, and authorizes the route's permission
// with the engine's live Can before the operation applies its own rules.

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/tenancy"
	"github.com/open-rails/authkit/verify"
)

// groupScopeCodes: a group-scoped route answers an unknown group as forbidden,
// not not_found, so it does not enumerate groups.
var groupScopeCodes = map[error]errmodel.Code{iam.ErrGroupNotFound: errmodel.CodeForbidden}

// GroupHandler returns the handler for one group route. It:
//  1. derives the caller's identity (401 if none);
//  2. resolves :group_id (`root` is the root group) to a live group;
//  3. refuses a group whose persona lacks the route, like an unknown group;
//  4. authorizes the route's permission on the group with the engine's live
//     Can, for every identity kind (403 on deny);
//  5. for a change to the root group, requires a user who signed in
//     recently (M7): 401 step_up_required otherwise, 403 for any other identity;
//  6. performs the operation, whose engine call applies its own rules.
func (s *Service) GroupHandler(op GroupOp) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, ok := verify.IdentityFromContext(r.Context())
		if !ok {
			s.fail(w, errmodel.CodeUnauthenticated)
			return
		}
		g, err := s.svc.Group(r.Context(), groupRef(r.PathValue("group_id")))
		if err == nil && g.DeletedAt != nil {
			err = iam.ErrGroupNotFound
		}
		if err != nil {
			s.writeError(w, remap(err, groupScopeCodes))
			return
		}
		if selected, ok := tenancy.From(r.Context()); ok && !selected.IsZero() && g.Persona != iam.RootPersona() && g.TenantID != selected {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		persona, ok := s.svc.PermissionGroupSchema().Persona(g.Persona)
		if !ok || !op.Available(persona) {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		group := iam.GroupByID(g.ID)
		allowed := false
		for _, perm := range op.Perms(persona) {
			if allowed, err = s.svc.Can(r.Context(), who, group, perm); err != nil || allowed {
				break
			}
		}
		globalAccountInvite := false
		if !allowed && err == nil && g.Persona == iam.TenantPersona() && (op == OpInvitationCreate || op == OpInvitationRevoke) {
			allowed, err = s.svc.Can(r.Context(), who, iam.RootGroup(), ident.RootUsersInvite)
			globalAccountInvite = allowed
		}
		if errors.Is(err, iam.ErrSessionRevoked) {
			s.writeError(w, err)
			return
		}
		if err != nil {
			s.serverErr(w, "database_error", err)
			return
		}
		if !allowed {
			s.fail(w, errmodel.CodeForbidden)
			return
		}
		if op.Mutates() && (g.Persona == iam.RootPersona() || g.Persona == iam.TenantPersona() || op.SignInFresh() || globalAccountInvite) && !s.recentUserSignIn(w, r, who) {
			return
		}

		switch op {
		case OpMembersList:
			s.groupMembersList(w, r, g)
		case OpMemberSet:
			s.groupMemberSet(w, r, g, who)
		case OpMemberRemove:
			s.groupMemberRemove(w, r, g, who)
		case OpRolesList:
			s.groupRolesList(w, r, g)
		case OpRoleGet:
			s.groupRoleGet(w, r, g)
		case OpRoleCreate:
			s.groupRoleCreate(w, r, g, who)
		case OpRoleUpdate:
			s.groupRoleUpdate(w, r, g, who)
		case OpRoleDelete:
			s.groupRoleDelete(w, r, g, who)
		case OpAPIKeysList:
			s.groupAPIKeyList(w, r, g)
		case OpAPIKeyMint:
			s.groupAPIKeyMint(w, r, g, who)
		case OpAPIKeyRevoke:
			s.groupAPIKeyRevoke(w, r, g, who, r.PathValue("id"))
		case OpInvitationsList:
			s.groupInvitationsList(w, r, g)
		case OpInvitationCreate:
			s.groupInvitationCreate(w, r, g, who)
		case OpInvitationRevoke:
			s.groupInvitationRevoke(w, r, g, who, r.PathValue("id"))
		case OpOAuthClientsList:
			s.groupOAuthClientsList(w, r, g)
		case OpOAuthClientGet:
			s.groupOAuthClientGet(w, r, g)
		case OpOAuthClientCreate:
			s.groupOAuthClientCreate(w, r, g, who)
		case OpOAuthClientUpdate:
			s.groupOAuthClientUpdate(w, r, g, who)
		case OpOAuthClientSecret:
			s.groupOAuthClientSecret(w, r, g, who)
		case OpOAuthClientDelete:
			s.groupOAuthClientDelete(w, r, g, who)
		case OpRemoteAppsList:
			s.groupRemoteAppsList(w, r, g)
		case OpRemoteAppCreate:
			s.groupRemoteAppCreate(w, r, g, who)
		case OpRemoteAppUpdate:
			s.groupRemoteAppUpdate(w, r, g, who)
		case OpRemoteAppDelete:
			s.groupRemoteAppDelete(w, r, g, who)
		default:
			s.fail(w, errmodel.CodeNotImplemented)
		}
	}
}

// rootGroupID is the {group_id} that addresses the root group.
const rootGroupID = "root"

// groupRef resolves a {group_id} path value.
func groupRef(id string) iam.GroupRef {
	if id == rootGroupID {
		return iam.RootGroup()
	}
	return iam.GroupByID(id)
}

// recentUserSignIn admits a change to the root group only from a user who
// signed in recently (CheckRecentSignIn, MFA-fresh when enrolled): API keys
// and applications never change root, and a stale session is asked to step
// up. It answers the refusal itself.
func (s *Service) recentUserSignIn(w http.ResponseWriter, r *http.Request, who auth.Identity) bool {
	if !state(who).IsUser() {
		s.fail(w, errmodel.CodeForbidden)
		return false
	}
	claims, err := callerClaims(r)
	if err == nil {
		err = s.svc.CheckRecentSignIn(r.Context(), claims)
	}
	if err != nil {
		s.writeError(w, err)
		return false
	}
	return true
}

// userSubjectID is the user behind identity, for operations only a user may
// perform; any other identity gets 403.
func (s *Service) userSubjectID(w http.ResponseWriter, who auth.Identity) (string, bool) {
	if !state(who).IsUser() {
		s.fail(w, errmodel.CodeForbidden)
		return "", false
	}
	return state(who).ID(), true
}

// groupRole resolves role text `<persona>:<name>` for a group of persona. The
// wire carries roles only in this qualified form.
func (s *Service) groupRole(persona iam.Persona, text string) (iam.Role, error) {
	role, err := s.svc.Role(text)
	if err != nil {
		return iam.Role{}, err
	}
	if role.Persona() != persona {
		return iam.Role{}, fmt.Errorf("%q is not a role of a %q group: %w", text, persona, iam.ErrRoleNotAssignable)
	}
	return role, nil
}

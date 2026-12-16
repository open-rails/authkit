package httpapi

// Member and role handlers of the group surface, plus the caller's own
// memberships and permissions.

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/rbac"
	"github.com/open-rails/authkit/internal/tenancy"
	"github.com/open-rails/authkit/verify"
)

// PathEnums are the values a path parameter takes, by name, for the
// generated contract: a member path's {kind} is the kind of subject it names.
var PathEnums = map[string][]string{"kind": {"users"}}

// memberSubject is the member a {kind}/{id} path names. The one kind is
// `users`; any other is 404. Nobody changes their own root role (ak#417).
func (s *Service) memberSubject(w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity) (iam.Subject, bool) {
	if !slices.Contains(PathEnums["kind"], r.PathValue("kind")) {
		s.fail(w, errmodel.CodeNotFound)
		return iam.Subject{}, false
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.fail(w, errmodel.CodeNotFound)
		return iam.Subject{}, false
	}
	if g.Persona == iam.RootPersona() && state(who).IsUser() && strings.EqualFold(id, state(who).ID()) {
		s.writeError(w, iam.ErrCannotTargetSelf)
		return iam.Subject{}, false
	}
	return iam.UserSubject(id), true
}

// groupMemberSet makes the member hold the body's role in the group,
// replacing the one it holds.
func (s *Service) groupMemberSet(w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity) {
	subject, ok := s.memberSubject(w, r, g, who)
	if !ok {
		return
	}
	var body MemberRoleRequest
	if err := decodeJSON(r, &body); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if strings.TrimSpace(body.Role) == "" {
		s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("role"))
		return
	}
	role, err := s.groupRole(g.Persona, body.Role)
	if err != nil {
		s.writeError(w, err)
		return
	}
	member, err := s.svc.SetGroupRole(r.Context(), who, iam.GroupByID(g.ID), subject, role)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, member)
}

// groupMemberRemove takes the member's role in the group; a non-member
// answers 204 too.
func (s *Service) groupMemberRemove(w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity) {
	subject, ok := s.memberSubject(w, r, g, who)
	if !ok {
		return
	}
	if err := s.svc.RemoveGroupMember(r.Context(), who, iam.GroupByID(g.ID), subject); err != nil {
		s.writeError(w, err)
		return
	}
	noContent(w)
}

// groupMembersList lists the role assignments in a group, a page at a time
// (?cursor=, ?limit=, and ?kind= / ?role= filters, repeatable).
// ?expand=user adds each user member's PublicUser: what anyone may see.
func (s *Service) groupMembersList(w http.ResponseWriter, r *http.Request, g iam.Group) {
	var query MemberListQuery
	if !s.readQuery(w, r, &query) {
		return
	}
	page, err := query.Page()
	if err != nil {
		s.writeError(w, err)
		return
	}
	q := iam.MemberQuery{Page: page, UserID: query.UserID}
	for _, e := range query.Expand {
		if e != "user" {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("expand"))
			return
		}
		q.WithUsers = true
	}
	for _, k := range query.Kind {
		q.Kinds = append(q.Kinds, iam.SubjectKind(k))
	}
	for _, text := range query.Role {
		role, err := s.groupRole(g.Persona, text)
		if err != nil {
			s.writeError(w, err)
			return
		}
		q.Roles = append(q.Roles, role)
	}
	members, err := s.svc.ListGroupMembers(r.Context(), iam.GroupByID(g.ID), q)
	if err != nil {
		s.writeError(w, err)
		return
	}
	list(w, members)
}

// handleMeGroupsGET is the cross-persona discovery endpoint: the caller's group
// memberships, a page at a time.
func (s *Service) handleMeGroupsGET(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	if !ok || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	p, ok := s.readPage(w, r)
	if !ok {
		return
	}
	page, err := s.svc.ListMemberships(r.Context(), iam.UserSubject(claims.UserID), p)
	if err != nil {
		s.writeError(w, err)
		return
	}
	list(w, page)
}

// handleMePermissionsGET is the caller's role and permissions in one group
// (?group_id=, `root` or absent for the root group), the permissions expanded
// over the persona's catalog so a client gates UI by set membership. An
// unknown group has none.
func (s *Service) handleMePermissionsGET(w http.ResponseWriter, r *http.Request) {
	who, ok := verify.IdentityFromContext(r.Context())
	if !ok {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	var q PermissionsQuery
	if !s.readQuery(w, r, &q) {
		return
	}
	sets, err := s.resolvePermissionSets(r.Context(), who, []string{q.GroupID}, q.Direct)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sets[q.GroupID])
}

const maxPermissionsBatchSize = 20

// handleMePermissionsBatchGET answers the caller's role and expanded
// permissions for up to 20 requested groups in one round trip
// (?group_id=root&group_id=<uuid>, optional ?direct=true). Unknown, deleted,
// cross-tenant, and ungranted non-root groups return empty sets without
// revealing existence or persona.
func (s *Service) handleMePermissionsBatchGET(w http.ResponseWriter, r *http.Request) {
	who, ok := verify.IdentityFromContext(r.Context())
	if !ok {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	var q PermissionsBatchQuery
	if !s.readQuery(w, r, &q) {
		return
	}
	requested := make([]string, 0, len(q.GroupID))
	seen := make(map[string]bool, len(q.GroupID))
	for _, raw := range q.GroupID {
		if raw == "" {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("group_id"))
			return
		}
		if seen[raw] {
			continue
		}
		seen[raw] = true
		requested = append(requested, raw)
		if len(requested) > maxPermissionsBatchSize {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("group_id"))
			return
		}
	}
	if len(requested) == 0 {
		writeJSON(w, http.StatusOK, PermissionBatch{Groups: map[string]PermissionSet{}})
		return
	}
	sets, err := s.resolvePermissionSets(r.Context(), who, requested, q.Direct)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, PermissionBatch{Groups: sets})
}

// resolvePermissionSets resolves any number of requested group IDs ("" or
// "root" for the root group, else UUIDs) in one batched group lookup and one
// batched EffectivePermissionsWithRoles pass, preserving anti-enumeration
// behavior for unknown, deleted, cross-tenant, and ungranted non-root groups.
func (s *Service) resolvePermissionSets(ctx context.Context, who auth.Identity, requested []string, direct bool) (map[string]PermissionSet, error) {
	out := make(map[string]PermissionSet, len(requested))
	var uuidIDs []string
	uuidForReq := make(map[string]string, len(requested))
	needRoot := false
	for _, reqID := range requested {
		out[reqID] = PermissionSet{GroupID: reqID, Permissions: []iam.Perm{}}
		if reqID == "" || reqID == rootGroupID {
			needRoot = true
			continue
		}
		if u, err := uuid.Parse(reqID); err == nil {
			canonical := u.String()
			uuidForReq[reqID] = canonical
			uuidIDs = append(uuidIDs, canonical)
		}
	}

	resolved := make(map[string]iam.Group, len(requested))
	if needRoot {
		g, err := s.svc.Group(ctx, iam.RootGroup())
		if err != nil && errmodel.CodeOf(err) != errmodel.CodeGroupNotFound {
			return nil, err
		}
		if err == nil && g.DeletedAt == nil {
			for _, reqID := range requested {
				if reqID == "" || reqID == rootGroupID {
					resolved[reqID] = g
				}
			}
		}
	}
	if len(uuidIDs) > 0 {
		groups, err := s.svc.Groups(ctx, uuidIDs)
		if err != nil {
			return nil, err
		}
		selected, hasTenant := tenancy.From(ctx)
		for reqID, canonical := range uuidForReq {
			g, ok := groups[canonical]
			if !ok || g.DeletedAt != nil {
				continue
			}
			if hasTenant && !selected.IsZero() && g.Persona != iam.RootPersona() && g.TenantID != selected {
				continue
			}
			resolved[reqID] = g
		}
	}
	if len(resolved) == 0 {
		return out, nil
	}

	refs := make([]iam.GroupRef, 0, len(resolved))
	seenGroup := make(map[string]bool, len(resolved))
	for _, g := range resolved {
		if !seenGroup[g.ID] {
			seenGroup[g.ID] = true
			refs = append(refs, iam.GroupByID(g.ID))
		}
	}
	byGroup, directRoles, err := s.svc.EffectivePermissionsWithRoles(ctx, who, refs, direct)
	if err != nil {
		return nil, err
	}

	schema := s.svc.PermissionGroupSchema()
	cs := state(who)
	for _, reqID := range requested {
		g, ok := resolved[reqID]
		if !ok {
			continue
		}
		ps := out[reqID]
		if persona, ok := schema.Persona(g.Persona); ok {
			ps.Permissions = rbac.Expand(persona.Permissions, byGroup[g.ID])
		}
		if cs.IsUser() && (!direct || cs.Group() == "" || cs.Group() == g.ID) {
			if role, ok := directRoles[g.ID]; ok && !role.IsZero() {
				ps.Role = &role
			}
		}
		if len(ps.Permissions) > 0 || ps.Role != nil || g.Persona == iam.RootPersona() {
			ps.GroupID = g.ID
			ps.Persona = g.Persona.String()
		}
		out[reqID] = ps
	}
	return out, nil
}

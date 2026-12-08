package httpapi

// Member and role handlers of the group surface, plus the caller's own
// memberships and permissions.

import (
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
	ref := iam.RootGroup()
	if q.GroupID != "" {
		ref = groupRef(q.GroupID)
	}
	out := PermissionSet{GroupID: q.GroupID, Permissions: []iam.Perm{}}
	g, err := s.svc.Group(r.Context(), ref)
	if errmodel.CodeOf(err) == errmodel.CodeGroupNotFound || err == nil && g.DeletedAt != nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	if err != nil {
		s.writeError(w, err)
		return
	}
	if selected, ok := tenancy.From(r.Context()); ok && !selected.IsZero() && g.Persona != iam.RootPersona() && g.TenantID != selected {
		writeJSON(w, http.StatusOK, out)
		return
	}
	if persona, ok := s.svc.PermissionGroupSchema().Persona(g.Persona); ok {
		if q.Direct {
			for _, permission := range persona.Permissions {
				allowed, err := s.svc.CanDirect(r.Context(), who, iam.GroupByID(g.ID), permission)
				if err != nil {
					s.writeError(w, err)
					return
				}
				if allowed {
					out.Permissions = append(out.Permissions, permission)
				}
			}
		} else {
			byGroup, err := s.svc.EffectivePermissions(r.Context(), who, []iam.GroupRef{iam.GroupByID(g.ID)})
			if err != nil {
				s.writeError(w, err)
				return
			}
			out.Permissions = rbac.Expand(persona.Permissions, byGroup[g.ID])
		}
	}
	if state(who).IsUser() && (!q.Direct || state(who).Group() == "" || state(who).Group() == g.ID) {
		subject := iam.UserSubject(state(who).ID())
		held, err := s.svc.GroupRoles(r.Context(), iam.GroupByID(g.ID), []iam.Subject{subject})
		if err != nil {
			s.writeError(w, err)
			return
		}
		if role, ok := held[subject]; ok && !role.IsZero() {
			out.Role = &role
		}
	}
	if len(out.Permissions) > 0 || out.Role != nil || g.Persona == iam.RootPersona() {
		out.GroupID = g.ID
		out.Persona = g.Persona.String()
	}
	writeJSON(w, http.StatusOK, out)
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
	resp := PermissionBatch{Groups: make(map[string]PermissionSet, len(requested))}
	if len(requested) == 0 {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	var uuidIDs []string
	uuidForReq := make(map[string]string, len(requested))
	for _, reqID := range requested {
		resp.Groups[reqID] = PermissionSet{GroupID: reqID, Permissions: []iam.Perm{}}
		if reqID == rootGroupID {
			continue
		}
		if u, err := uuid.Parse(reqID); err == nil {
			canonical := u.String()
			uuidForReq[reqID] = canonical
			uuidIDs = append(uuidIDs, canonical)
		}
	}

	resolved := make(map[string]iam.Group, len(requested))
	if seen[rootGroupID] {
		g, err := s.svc.Group(r.Context(), iam.RootGroup())
		if err != nil && errmodel.CodeOf(err) != errmodel.CodeGroupNotFound {
			s.writeError(w, err)
			return
		}
		if err == nil && g.DeletedAt == nil {
			resolved[rootGroupID] = g
		}
	}
	if len(uuidIDs) > 0 {
		groups, err := s.svc.Groups(r.Context(), uuidIDs)
		if err != nil {
			s.writeError(w, err)
			return
		}
		selected, hasTenant := tenancy.From(r.Context())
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

	var byGroup map[string][]iam.Perm
	if !q.Direct && len(resolved) > 0 {
		refs := make([]iam.GroupRef, 0, len(resolved))
		seenGroup := make(map[string]bool, len(resolved))
		for _, g := range resolved {
			if !seenGroup[g.ID] {
				seenGroup[g.ID] = true
				refs = append(refs, iam.GroupByID(g.ID))
			}
		}
		var err error
		byGroup, err = s.svc.EffectivePermissions(r.Context(), who, refs)
		if err != nil {
			s.writeError(w, err)
			return
		}
	}

	for _, reqID := range requested {
		g, ok := resolved[reqID]
		if !ok {
			continue
		}
		out := resp.Groups[reqID]
		if persona, ok := s.svc.PermissionGroupSchema().Persona(g.Persona); ok {
			if q.Direct {
				for _, permission := range persona.Permissions {
					allowed, err := s.svc.CanDirect(r.Context(), who, iam.GroupByID(g.ID), permission)
					if err != nil {
						s.writeError(w, err)
						return
					}
					if allowed {
						out.Permissions = append(out.Permissions, permission)
					}
				}
			} else {
				out.Permissions = rbac.Expand(persona.Permissions, byGroup[g.ID])
			}
		}
		if state(who).IsUser() && (!q.Direct || state(who).Group() == "" || state(who).Group() == g.ID) {
			subject := iam.UserSubject(state(who).ID())
			held, err := s.svc.GroupRoles(r.Context(), iam.GroupByID(g.ID), []iam.Subject{subject})
			if err != nil {
				s.writeError(w, err)
				return
			}
			if role, ok := held[subject]; ok && !role.IsZero() {
				out.Role = &role
			}
		}
		if len(out.Permissions) > 0 || out.Role != nil || g.Persona == iam.RootPersona() {
			out.GroupID = g.ID
			out.Persona = g.Persona.String()
		}
		resp.Groups[reqID] = out
	}
	writeJSON(w, http.StatusOK, resp)
}

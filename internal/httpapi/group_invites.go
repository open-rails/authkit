package httpapi

// Invitation handlers of the group surface: invite links and emailed
// invitations are one resource.

import (
	"errors"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/verify"
)

// groupInvitationCreate makes an invite link (no email), whose code is
// answered once (201), or emails an invitation (202). The 202 is the same for
// every address, so it never reveals whether an account holds it; the role
// lands only when someone registers with it, or the account that proved the
// address redeems it signed in. Where email is unavailable nothing is sent and
// the invitation is answered like a link (201), for the inviter to share. On
// root, an email with no role invites someone to register (root:users:invite).
// Each inviter has a budget of its own, beside the route's per-address one.
func (s *Service) groupInvitationCreate(w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity) {
	var body InvitationCreateRequest
	if err := decodeJSON(r, &body); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if s.rateLimitedByCaller(w, r, ratelimit.RLInviteCreateAccount, who) {
		return
	}
	n := iam.NewInvitation{ExpiresAt: body.ExpiresAt}
	if text := strings.TrimSpace(body.Role); text != "" {
		role, err := s.groupRole(g.Persona, text)
		if err != nil {
			s.writeError(w, err)
			return
		}
		n.Role = role
	}
	if strings.TrimSpace(body.Email) == "" {
		if n.Role.IsZero() {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("role"))
			return
		}
		created, err := s.svc.CreateInvitation(r.Context(), who, iam.GroupByID(g.ID), n)
		if err != nil {
			s.writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
		return
	}
	n.Email = contact.NormalizeEmail(body.Email)
	if err := contact.ValidateEmail(n.Email); err != nil {
		s.writeError(w, err)
		return
	}
	if s.rateLimitedByIdentifier(w, r, ratelimit.RLInviteCreateIdentifier, n.Email) {
		return
	}
	created, err := s.svc.CreateInvitation(r.Context(), who, iam.GroupByID(g.ID), n)
	if err != nil {
		s.writeError(w, err)
		return
	}
	if !created.Emailed {
		writeJSON(w, http.StatusCreated, created)
		return
	}
	accepted(w)
}

// groupInvitationsList lists the group's links and email invitations,
// newest first (?cursor=, ?limit=), never their codes.
func (s *Service) groupInvitationsList(w http.ResponseWriter, r *http.Request, g iam.Group) {
	p, ok := s.readPage(w, r)
	if !ok {
		return
	}
	page, err := s.svc.ListInvitations(r.Context(), iam.GroupByID(g.ID), p)
	if err != nil {
		s.writeError(w, err)
		return
	}
	list(w, page)
}

// groupInvitationRevoke revokes the group's invitation {id}; a revoked,
// redeemed or unknown one answers 204 too.
func (s *Service) groupInvitationRevoke(w http.ResponseWriter, r *http.Request, g iam.Group, who auth.Identity, id string) {
	if err := s.svc.RevokeInvitation(r.Context(), who, iam.GroupByID(g.ID), id); err != nil && !errors.Is(err, iam.ErrInvitationNotFound) {
		s.writeError(w, err)
		return
	}
	noContent(w)
}

// handleInvitationRedeemPOST redeems an invitation's code for the signed-in
// user, assigning its role (an emailed one only to the account that proved
// its address). Persona-agnostic: the code resolves to its own group.
func (s *Service) handleInvitationRedeemPOST(w http.ResponseWriter, r *http.Request) {
	who, ok := verify.IdentityFromContext(r.Context())
	if !ok || !state(who).IsUser() {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	var body InvitationRedeemRequest
	if err := decodeJSON(r, &body); err != nil || strings.TrimSpace(body.Code) == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	res, err := s.svc.RedeemInvitation(r.Context(), who, strings.TrimSpace(body.Code))
	if err != nil {
		s.writeError(w, err)
		return
	}
	g, err := s.svc.Group(r.Context(), iam.GroupByID(res.GroupID))
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, iam.Membership{Group: g, Role: res.Role})
}

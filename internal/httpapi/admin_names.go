package httpapi

import (
	"net/http"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/verify"
)

func (s *Service) handleAdminNameReservationsGET(w http.ResponseWriter, r *http.Request) {
	var q NameReservationListQuery
	if !s.readQuery(w, r, &q) {
		return
	}
	page, err := q.Page()
	if err != nil {
		s.writeError(w, err)
		return
	}
	in := iam.NameReservationQuery{Name: q.Name, Page: page}
	for _, h := range q.Holds {
		in.Holds = append(in.Holds, iam.NameHold(h))
	}
	out, err := s.svc.NameReservations(r.Context(), in)
	if err != nil {
		s.writeError(w, err)
		return
	}
	list(w, out)
}

// handleAdminNameReleasePOST releases reserved names as the signed-in
// person, who must hold root:users:delete before anything else is checked.
func (s *Service) handleAdminNameReleasePOST(w http.ResponseWriter, r *http.Request) {
	var req NameReleaseRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	who, ok := verify.IdentityFromContext(r.Context())
	if !ok {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	if _, ok := s.userSubjectID(w, who); !ok {
		return
	}
	out, err := s.svc.ReleaseNames(r.Context(), who, iam.NameRelease{Name: req.Name, Holds: req.Holds, Reason: req.Reason, DryRun: req.DryRun})
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

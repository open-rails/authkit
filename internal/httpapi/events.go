package httpapi

import (
	"net/http"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/verify"
)

func (s *Service) handleEventsGET(w http.ResponseWriter, r *http.Request) {
	// kind was type's old name: refused, so an old client never reads every type.
	if r.URL.Query().Has("kind") {
		s.fail(w, errmodel.CodeEventKindRemoved)
		return
	}
	var query EventQuery
	if !s.readQuery(w, r, &query) {
		return
	}
	who, ok := verify.IdentityFromContext(r.Context())
	if !ok {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	// The log exposes the same private account facts as the user directory.
	// Authority mode never falls back to a tenant grant. Selecting a tenant
	// comes from trusted dispatch, not from data inside the cursor.
	allowed, err := s.svc.Can(r.Context(), who, iam.RootGroup(), ident.RootUsersRead)
	if err == nil && !allowed && !query.Authority {
		tenant, scopeErr := s.svc.AccountScope(r.Context())
		if scopeErr != nil {
			err = scopeErr
		} else {
			allowed, err = s.svc.Can(r.Context(), who, tenant, ident.Perm("tenant:users:read"))
		}
	}
	if err != nil {
		s.writeError(w, err)
		return
	}
	if !allowed {
		s.fail(w, errmodel.CodeForbidden)
		return
	}
	q := iam.EventQuery{After: query.After, Authority: query.Authority, Types: query.Types}
	if query.Limit != nil {
		q.Limit = *query.Limit
		if q.Limit == 0 {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("limit"))
			return
		}
	}
	page, err := s.svc.ListEvents(r.Context(), q)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

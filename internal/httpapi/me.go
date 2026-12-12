package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/verify"
)

// The caller's own account: GET/PATCH/DELETE /me, GET /me/security and
// DELETE /me/providers/{provider}. The profile projection is the engine's
// (ak#318); the transport adds what the verified claims and the provider
// registry know.

func (s *Service) handleMeGET(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	if !ok || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	s.writeProfile(w, r, claims)
}

// handleMePATCH changes the caller's username and preferred language in one
// UpdateUser call (the rename policy applies) and answers the profile.
func (s *Service) handleMePATCH(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	who, hasIdentity := verify.IdentityFromContext(r.Context())
	if !ok || !hasIdentity || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	var body ProfileUpdateRequest
	if err := decodeJSON(r, &body); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	var update iam.UserUpdate
	if body.Username != nil {
		name := strings.TrimSpace(*body.Username)
		if name == "" {
			s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("username"))
			return
		}
		update.Username = &name
	}
	if body.PreferredLanguage != nil {
		language, err := authflow.NormalizePreferredLanguage(strings.TrimSpace(*body.PreferredLanguage))
		if err != nil || !acceptable(s.cfg, language) {
			s.fail(w, errmodel.CodeInvalidPreferredLanguage)
			return
		}
		update.PreferredLanguage = &language
	}
	if _, err := s.svc.UpdateUser(r.Context(), who, claims.UserID, update); err != nil {
		s.writeError(w, err)
		return
	}
	s.writeProfile(w, r, claims)
}

func (s *Service) handleMeSecurityGET(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	if !ok || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	security, err := s.svc.UserSecurity(r.Context(), s.profileInput(claims))
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, security)
}

// handleMeDELETE deletes the caller's own account (restorable until purge);
// the route requires a recent sign-in.
func (s *Service) handleMeDELETE(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	who, hasIdentity := verify.IdentityFromContext(r.Context())
	if !ok || !hasIdentity || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	res, err := s.svc.DeleteUsers(r.Context(), who, []string{claims.UserID})
	if err := opErr(res, err); err != nil {
		if errmodel.As(err) == nil {
			s.serverErr(w, "failed_to_delete", err)
			return
		}
		s.writeError(w, err)
		return
	}
	s.clearRefreshCookie(w, r)
	noContent(w)
}

// handleMeProviderDELETE unlinks a provider unless it is the caller's last way
// to sign in (every sign-in method counts); the route requires a recent
// sign-in. A provider not linked is 404 provider_not_linked.
func (s *Service) handleMeProviderDELETE(w http.ResponseWriter, r *http.Request) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	if !ok || claims.UserID == "" {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if provider == "" {
		s.fail(w, errmodel.CodeInvalidProvider)
		return
	}
	if err := s.svc.UnlinkProvider(r.Context(), claims.UserID, provider); err != nil {
		s.writeError(w, err)
		return
	}
	noContent(w)
}

// writeProfile answers the caller's UserProfile.
func (s *Service) writeProfile(w http.ResponseWriter, r *http.Request, claims verify.Claims) {
	profile, err := s.svc.UserProfile(r.Context(), s.profileInput(claims))
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Service) profileInput(claims verify.Claims) authflow.ProfileInput {
	return authflow.ProfileInput{
		UserID:          claims.UserID,
		ClaimsUsername:  claims.Username,
		AuthTime:        claims.AuthTime,
		StepUpSatisfied: authflow.RecentSignIn(claims.AuthTime, claims.AMR, claims.MFAEnrolled, time.Now()),
		AuthMethods:     claims.AMR,
	}
}

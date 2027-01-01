package httpapi

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ratelimit"
	"github.com/open-rails/authkit/verify"
)

// writeDeviceKeySignIn answers a device key's sign-in: an access token with no
// refresh token, and the key (current).
func (s *Service) writeDeviceKeySignIn(w http.ResponseWriter, r *http.Request, result authflow.DeviceKeyAuthResult) {
	key := result.DeviceKey
	key.Current = true
	out := authflow.LoginOutcome{Kind: authflow.LoginSessionIssued, UserID: result.UserID, Session: &authflow.IssuedSession{AccessToken: result.AccessToken, AccessExpiresAt: result.ExpiresAt}}
	s.writeAuthResult(w, r, out, authExtras{deviceKey: &key})
}

func (s *Service) handleDeviceKeyEnrollBeginPOST(w http.ResponseWriter, r *http.Request) {
	var req DeviceKeyEnrollBeginRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	email := contact.NormalizeEmail(req.Email)
	if len(email) > 320 || contact.ValidateEmail(email) != nil || len(strings.TrimSpace(req.PublicKey)) != base64.RawURLEncoding.EncodedLen(mldsa.MLDSA65PublicKeySize) || len(strings.TrimSpace(req.Label)) > 128 {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	result, err := s.svc.BeginDeviceKeyEnrollment(r.Context(), email, req.PublicKey, req.Label)
	if err != nil {
		if errors.Is(err, authflow.ErrProofUnverifiable) {
			s.fail(w, errmodel.CodeInvalidRequest)
			return
		}
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DeviceKeyEnrollment{EnrollmentID: result.ID, Challenge: result.Challenge, ExpiresAt: result.ExpiresAt})
}

func (s *Service) handleDeviceKeyEnrollFinishPOST(w http.ResponseWriter, r *http.Request) {
	var req DeviceKeyEnrollFinishRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if len(strings.TrimSpace(req.EnrollmentID)) != 43 || len(strings.TrimSpace(req.Code)) != 6 || len(strings.TrimSpace(req.Signature)) != base64.RawURLEncoding.EncodedLen(mldsa.MLDSA65SignatureSize) || len(strings.TrimSpace(req.SecondFactor)) > 32 {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if s.rateLimitedByIdentifier(w, r, ratelimit.RLDeviceKeyEnrollFinish, req.EnrollmentID) {
		return
	}
	result, err := s.svc.FinishDeviceKeyEnrollment(r.Context(), req.EnrollmentID, req.Code, req.Signature, req.SecondFactor)
	if err != nil {
		var secondFactor *authflow.DeviceKeySecondFactorRequired
		var recovery *authflow.DeviceKeyRecoveryRequired
		switch {
		case errors.As(err, &recovery):
			// Nothing enrolled, and the ceremony stays live: once the token is
			// confirmed, the same finish succeeds.
			s.fail(w, errmodel.CodeAccountRecoveryRequired, errmodel.WithDetails(recovery.Confirmation))
		case errors.As(err, &secondFactor):
			// Email code and key proof are valid; the ceremony stays live for a
			// retry that carries the second factor in code_2fa.
			s.fail(w, errmodel.CodeTwoFARequired, errmodel.WithParam("code_2fa"), errmodel.WithDetails(TwoFactorRequired{Method: secondFactor.Method}))
		case errors.Is(err, authflow.ErrProofUnverifiable), errors.Is(err, authflow.ErrProofMismatch):
			s.svc.RecordFailedDeviceKeyEnrollment(r.Context(), req.EnrollmentID)
			s.fail(w, errmodel.CodeInvalidCode)
		case errors.Is(err, errmodel.ErrUserBanned):
			s.fail(w, errmodel.CodeInvalidCredentials) // without the ban's end
		default:
			s.writeError(w, err)
		}
		return
	}
	s.writeDeviceKeySignIn(w, r, result)
}

func (s *Service) handleDeviceKeyLoginBeginPOST(w http.ResponseWriter, r *http.Request) {
	var req DeviceKeyLoginBeginRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if len(strings.TrimSpace(req.DeviceKeyID)) != 36 {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if s.rateLimitedByIdentifier(w, r, ratelimit.RLDeviceKeyLoginBegin, req.DeviceKeyID) {
		return
	}
	result, err := s.svc.BeginDeviceKeyLogin(r.Context(), req.DeviceKeyID)
	if err != nil {
		if errors.Is(err, authflow.ErrProofUnverifiable) {
			s.fail(w, errmodel.CodeInvalidRequest)
			return
		}
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DeviceKeyLoginChallenge{ChallengeID: result.ID, Challenge: result.Challenge, ExpiresAt: result.ExpiresAt})
}

func (s *Service) handleDeviceKeyLoginFinishPOST(w http.ResponseWriter, r *http.Request) {
	var req DeviceKeyLoginFinishRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if len(strings.TrimSpace(req.ChallengeID)) != 43 || len(strings.TrimSpace(req.Signature)) != base64.RawURLEncoding.EncodedLen(mldsa.MLDSA65SignatureSize) {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if s.rateLimitedByIdentifier(w, r, ratelimit.RLDeviceKeyLoginFinish, req.ChallengeID) {
		return
	}
	result, err := s.svc.FinishDeviceKeyLogin(r.Context(), req.ChallengeID, req.Signature)
	if err != nil {
		switch {
		case errors.Is(err, iam.ErrDeviceKeysDisabled):
			s.fail(w, errmodel.CodeDeviceKeysDisabled)
		// An unknown, revoked or banned key, or a challenge that is spent or
		// badly signed: one refusal for all. No password was asked for.
		case errors.Is(err, authflow.ErrProofUnverifiable), errors.Is(err, authflow.ErrProofMismatch), errors.Is(err, errmodel.ErrUserBanned):
			s.fail(w, errmodel.CodeAuthenticationFailed)
		// A second factor the key never proved (re-enroll it with code_2fa), or a
		// proof that could not be checked: a logged 5xx the client retries.
		default:
			s.writeError(w, err)
		}
		return
	}
	s.writeDeviceKeySignIn(w, r, result)
}

func deviceKeyCaller(r *http.Request) (verify.Claims, bool) {
	claims, ok := verify.ClaimsFromContext(r.Context())
	return claims, ok && claims.UserID != "" && claims.DeviceKeyID != "" && claims.HasAMR("device_key")
}

// handleDeviceKeysDELETE revokes the caller's other device keys. Only an
// enrollment's token may: it proves both the key and the account's email.
func (s *Service) handleDeviceKeysDELETE(w http.ResponseWriter, r *http.Request) {
	claims, ok := deviceKeyCaller(r)
	if !ok {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	if !claims.HasAMR("email") {
		s.fail(w, errmodel.CodeForbidden)
		return
	}
	if err := s.svc.RevokeOtherDeviceKeys(r.Context(), claims.UserID, claims.DeviceKeyID); err != nil {
		s.fail(w, errmodel.CodeUnauthenticated)
		return
	}
	noContent(w)
}

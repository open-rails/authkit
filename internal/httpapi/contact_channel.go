package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
	"github.com/open-rails/authkit/verify"
)

// contactChannel binds one contact channel — email or phone — to its
// validator, normalizer, sender, engine calls and wire codes. Verification and
// password reset have ONE route each and dispatch through contactChannelFor:
// an identifier with "@" is an email, anything else is a phone number — the
// rule passwordless login already applies (#312). A reset takes a username
// first. A contact change names its channel (PUT /me/email, PUT /me/phone).
type contactChannel struct {
	validate        func(string) error
	normalize       func(string) string
	senderAvailable func() bool

	requestVerification  func(context.Context, string) (string, error)
	requestChange        func(ctx context.Context, userID, id string) (string, error)
	requestPasswordReset func(ctx context.Context, id string, ip, ua *string) error

	errUnavailable errmodel.Code
}

func (s *Service) emailChannel() contactChannel {
	return contactChannel{
		validate:            contact.ValidateEmail,
		normalize:           contact.NormalizeEmail,
		senderAvailable:     s.svc.EmailAvailable,
		requestVerification: s.svc.RequestEmailVerification,
		requestChange:       s.svc.RequestEmailChange,
		requestPasswordReset: func(ctx context.Context, id string, ip, ua *string) error {
			return s.svc.RequestPasswordReset(ctx, id, 0, ip, ua)
		},
		errUnavailable: errmodel.CodeEmailUnavailable,
	}
}

func (s *Service) phoneChannel() contactChannel {
	return contactChannel{
		validate:            contact.ValidatePhone,
		normalize:           contact.NormalizePhone,
		senderAvailable:     s.svc.SMSAvailable,
		requestVerification: s.svc.RequestPhoneVerification,
		requestChange:       s.svc.RequestPhoneChange,
		requestPasswordReset: func(ctx context.Context, id string, ip, ua *string) error {
			return s.svc.RequestPhonePasswordReset(ctx, id, 0, ip, ua)
		},
		errUnavailable: errmodel.CodeSMSUnavailable,
	}
}

// contactChannelFor classifies identifier and returns its channel with the
// validated, normalized value.
func (s *Service) contactChannelFor(identifier string) (contactChannel, string, error) {
	identifier = strings.TrimSpace(identifier)
	ch := s.phoneChannel()
	if strings.Contains(identifier, "@") {
		ch = s.emailChannel()
	}
	if err := ch.validate(identifier); err != nil {
		return ch, "", err
	}
	return ch, ch.normalize(identifier), nil
}

// requireContactChannel is contactChannelFor for request handlers: a missing
// identifier is invalid_request, a malformed one gets its validation code.
func (s *Service) requireContactChannel(w http.ResponseWriter, identifier string) (contactChannel, string, bool) {
	if strings.TrimSpace(identifier) == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return contactChannel{}, "", false
	}
	ch, id, err := s.contactChannelFor(identifier)
	if err != nil {
		s.writeError(w, err)
		return contactChannel{}, "", false
	}
	return ch, id, true
}

// POST /verify/request — {identifier}: sends a proof to the address. 202 with
// a challenge for every well-formed identifier; a code or link goes only to
// an unproven account or pending registration within the address's send
// quota, so the answer never reveals either. Changing the caller's own
// address is PUT /me/email and /me/phone.
func (s *Service) handleVerifyRequestPOST(w http.ResponseWriter, r *http.Request) {
	var req IdentifierRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	ch, id, ok := s.requireContactChannel(w, req.Identifier)
	if !ok {
		return
	}
	if !ch.senderAvailable() {
		s.writeError(w, errmodel.E(ch.errUnavailable))
		return
	}
	challenge, err := ch.requestVerification(r.Context(), id)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, CodeChallenge{Challenge: challenge})
}

// POST /verify/confirm — {challenge, code} or {token}, and a sign-in's
// password_proof. A code is checked only against the challenge it names.
func (s *Service) handleVerifyConfirmPOST(w http.ResponseWriter, r *http.Request) {
	var req VerifyConfirmRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	in := authflow.VerificationInput{Identifier: strings.TrimSpace(req.Identifier), Challenge: strings.TrimSpace(req.Challenge), Code: strings.ToUpper(strings.TrimSpace(req.Code)),
		Token: strings.TrimSpace(req.Token), PasswordProof: strings.TrimSpace(req.PasswordProof), UserAgent: r.UserAgent(), IP: s.requestIP(r)}
	if in.Token != "" && in.Code != "" || in.Token == "" && in.Code == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if in.Code != "" && in.Challenge == "" {
		s.fail(w, errmodel.CodeInvalidRequest, errmodel.WithParam("challenge"))
		return
	}
	if in.Identifier != "" {
		_, id, ok := s.requireContactChannel(w, in.Identifier)
		if !ok {
			return
		}
		in.Identifier = id
	}
	if claims, ok := verify.ClaimsFromContext(r.Context()); ok {
		in.UserID, in.SessionID = claims.UserID, claims.SessionID
	}
	out, err := s.svc.ConfirmVerification(r.Context(), in)
	if err != nil {
		switch {
		case !errors.Is(err, authflow.ErrProofUnverifiable) && !errors.Is(err, authflow.ErrProofMismatch):
			s.writeError(w, err)
		case in.Token == "":
			s.fail(w, errmodel.CodeInvalidCode)
		default:
			// One answer for every failed link: it never tells whether the
			// address has an account or is already verified (N9).
			s.fail(w, errmodel.CodeInvalidLink)
		}
		return
	}
	// A contact change confirmed signs nobody in.
	if out.Kind == authflow.LoginContactChanged {
		noContent(w)
		return
	}
	s.writeAuthResult(w, r, out, authExtras{})
}

// POST /password/reset/request — {identifier}: a username, an email address or
// an E.164 phone number. Always 202 for a well-formed one: existence is never
// revealed.
func (s *Service) handlePasswordResetRequestPOST(w http.ResponseWriter, r *http.Request) {
	var req IdentifierRequest
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Identifier) == "" {
		accepted(w)
		return
	}
	ua, ip := r.UserAgent(), s.requestIP(r)
	identifier := strings.TrimSpace(req.Identifier)
	if naming.ValidateImport(identifier) == nil {
		if err := s.svc.RequestPasswordResetByUsername(r.Context(), identifier, 0, &ip, &ua); err != nil {
			s.writeError(w, err)
			return
		}
		accepted(w)
		return
	}
	ch, id, err := s.contactChannelFor(identifier)
	if err != nil {
		refundRoute(r)
		if !strings.ContainsAny(identifier[:1], "+0123456789") && !strings.Contains(identifier, "@") {
			err = errmodel.ErrInvalidIdentifier // a mistyped name, not a phone number
		}
		s.writeError(w, err)
		return
	}
	if !ch.senderAvailable() {
		s.writeError(w, errmodel.E(ch.errUnavailable))
		return
	}
	if err := ch.requestPasswordReset(r.Context(), id, &ip, &ua); err != nil {
		s.writeError(w, err)
		return
	}
	accepted(w)
}

// POST /password/reset/confirm — {token, new_password}.
func (s *Service) handlePasswordResetConfirmPOST(w http.ResponseWriter, r *http.Request) {
	var req PasswordResetConfirmRequest
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" || req.NewPassword == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	if err := s.svc.ValidatePassword(req.NewPassword); err != nil {
		s.writeError(w, err)
		return
	}
	if _, err := s.svc.ConfirmPasswordReset(r.Context(), strings.TrimSpace(req.Token), req.NewPassword); err != nil {
		if authflow.ValidationErrorCode(err) != "" {
			s.writeError(w, err)
			return
		}
		if s.confirmBackendFailed(w, r, "password_reset_confirm", "confirm_password_reset", err) {
			return
		}
		s.fail(w, errmodel.CodeInvalidLink)
		return
	}
	noContent(w)
}

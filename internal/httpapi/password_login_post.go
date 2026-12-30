package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ratelimit"
)

// passwordLoginCaptchaThreshold is the number of failed password logins from
// one IP within the sliding RLPasswordLoginFailed window (15m) before an
// adaptive login CAPTCHA is required.
const passwordLoginCaptchaThreshold = 5

// handlePasswordLoginPOST: decode, rate-limit, adaptive captcha after repeated
// IP failures, one engine call, one switch.
// The login policy (identifier resolution, pending-registration recovery, the
// verification gate, credentials, the account gate, 2FA, session) is
// authkit.PasswordLogin (ak#318).
func (s *Service) handlePasswordLoginPOST(w http.ResponseWriter, r *http.Request) {
	var req PasswordLoginRequest
	if err := decodeJSON(r, &req); err != nil || req.Password == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}
	// Passwords are high-entropy secrets: the route's per-address bucket is
	// the only limit, so no stranger can lock an account out.
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}

	failKey := ratelimit.RLPasswordLoginFailed + ":ip:" + s.addressKey(r)
	if s.loginCaptcha != nil && s.rl != nil {
		probe := s.rl.Allow(r.Context(), ratelimit.RLPasswordLoginFailed, failKey)
		priorFailures := probe.Limit
		if probe.Allowed {
			s.rl.Refund(r.Context(), ratelimit.RLPasswordLoginFailed, failKey, probe)
			priorFailures = probe.Limit - probe.Remaining - 1
		}
		if !probe.Allowed || priorFailures >= passwordLoginCaptchaThreshold {
			if strings.TrimSpace(req.CaptchaToken) == "" {
				s.fail(w, errmodel.CodeCaptchaRequired)
				return
			}
			if !s.verifyCaptcha(w, r, s.loginCaptcha, req.CaptchaToken) {
				return
			}
		}
	}

	out, err := s.svc.PasswordLogin(r.Context(), authflow.PasswordLoginInput{
		Identifier: identifier, Password: req.Password, UserAgent: r.UserAgent(), IP: s.requestIP(r),
	})
	if err != nil {
		s.writeError(w, err)
		return
	}
	if out.Kind == authflow.LoginRejected && (errors.Is(out.Reason, errmodel.ErrInvalidCredentials) || out.CountIPFailure) && s.rl != nil {
		// Record every failed login in the sliding 15m window (including
		// post-threshold failures and wrong-password attempts against
		// forced-reset accounts) and never reset on success, so neither
		// waiting out older timestamps nor alternating with a burner account
		// bypasses adaptive CAPTCHA.
		_ = s.rl.Allow(r.Context(), ratelimit.RLPasswordLoginFailed, failKey)
	}
	s.writeAuthResult(w, r, out, authExtras{})
}

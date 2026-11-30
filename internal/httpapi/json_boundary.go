package httpapi

import (
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/dpop"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/jose"
)

// guardJSONAPI runs before credentials, authorization or rate-limit budgets are
// consumed. Browser OIDC callbacks have their own state binding and form format.
func (s *Service) guardJSONAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Incoming HTTP framing identifies empty bodies even when host middleware
		// has wrapped http.NoBody (for example with MaxBytesReader).
		if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				s.fail(w, errmodel.CodeUnsupportedMediaType)
				return
			}
		}
		if _, cookies := refreshCookieEnabled(r); cookies && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !s.cookieOriginAllowed(r) {
			s.fail(w, errmodel.CodeOriginNotAllowed)
			return
		}
		r, ok := s.signInKey(w, r)
		if !ok {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// signInKey verifies the DPoP proof of a request that presents no
// DPoP-bound token (a sign-in, a refresh), and records its key for the
// session the request issues or rotates (RFC 9449 §5). A proof for a bound
// token is the route's to verify; a session such a request issues (an
// enrollment finishing a sign-in) is bound to the token's key, useless to
// anyone without it. A proof that fails is refused.
func (s *Service) signInKey(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if token, bound := jose.RequestToken(r); bound {
		if _, jkt, err := jose.Confirmation(token); err == nil && jkt != "" {
			return r.WithContext(authflow.WithDPoPKey(r.Context(), jkt)), true
		}
		return r, true
	}
	if len(r.Header.Values("DPoP")) == 0 {
		return r, true
	}
	jkt, err := s.verifyDPoP(w, r, dpop.Check{URL: s.requestURL(r)})
	switch {
	case errors.Is(err, dpop.ErrReplayUnavailable):
		s.serverErr(w, "dpop_replay_unavailable", err)
		return r, false
	case errors.Is(err, dpop.ErrNonceRequired):
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256"`)
		s.fail(w, errmodel.CodeUseDPoPNonce)
		return r, false
	case err != nil:
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256"`)
		s.fail(w, errmodel.CodeSenderProofRequired)
		return r, false
	}
	return r.WithContext(authflow.WithDPoPKey(r.Context(), jkt)), true
}

// verifyDPoP verifies r's proof against c with this server's replay store
// and nonces, and returns its key's thumbprint. The nonce the client is to
// use next goes in the response's DPoP-Nonce: a refusal's to retry with, or
// a fresher one (RFC 9449 §8.2).
func (s *Service) verifyDPoP(w http.ResponseWriter, r *http.Request, c dpop.Check) (string, error) {
	c.Replay, c.Nonces = s.replays.Claim, s.nonces
	proof, err := dpop.Verify(r, c)
	var challenge *dpop.NonceChallenge
	switch {
	case errors.As(err, &challenge):
		w.Header().Set("DPoP-Nonce", challenge.Nonce)
	case err == nil && proof.Nonce != "":
		w.Header().Set("DPoP-Nonce", proof.Nonce)
	}
	return proof.Thumbprint, err
}

// requestURL is where clients reach r: the issuer plus r's path
// beneath BasePath, the URL a DPoP proof names.
func (s *Service) requestURL(r *http.Request) string {
	return s.PublicURL(r.URL.EscapedPath())
}

// PublicURL is path, served beneath BasePath, as clients reach it
// (beneath the Issuer): what a DPoP proof to it names.
func (s *Service) PublicURL(path string) string {
	return strings.TrimRight(s.surface.PublicURL, "/") + strings.TrimPrefix(path, strings.TrimRight(s.surface.Base, "/"))
}

// requireSignInKey refuses, before any work, a sign-in step that names no
// DPoP key: every session is bound, so a flow's first step (a password, a
// sign-up, a code) proves the key its session will be bound to, and no
// code, challenge or token is spent or minted for a key that never comes.
func requireSignInKey(s *Service, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authflow.DPoPKey(r.Context()) == "" {
			w.Header().Set("WWW-Authenticate", `DPoP algs="ES256"`)
			s.fail(w, errmodel.CodeSenderProofRequired)
			return
		}
		next.ServeHTTP(w, r)
	})
}

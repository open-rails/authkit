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
	"github.com/open-rails/authkit/verify"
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
		next.ServeHTTP(w, r)
	})
}

type dpopFailure struct {
	unavailable     bool
	oauthCode       string
	description     string
	wwwAuthenticate string
	apiCode         errmodel.Code
}

// classifyDPoPError maps a dpop.Verify failure onto both OAuth/SCIM and
// AuthKit JSON error/challenge representations in one place.
func classifyDPoPError(err error, resourceServer bool) dpopFailure {
	switch {
	case errors.Is(err, dpop.ErrReplayUnavailable):
		return dpopFailure{
			unavailable: true,
			description: "the DPoP proof cannot be checked now",
		}
	case errors.Is(err, dpop.ErrNonceRequired):
		desc := "Authorization server requires nonce in DPoP proof"
		if resourceServer {
			desc = "Resource server requires nonce in DPoP proof"
		}
		return dpopFailure{
			oauthCode:       authflow.OAuthUseDPoPNonce,
			description:     desc,
			wwwAuthenticate: `DPoP error="use_dpop_nonce", algs="ML-DSA-65 ES256"`,
			apiCode:         errmodel.CodeUseDPoPNonce,
		}
	default:
		return dpopFailure{
			oauthCode:       authflow.OAuthInvalidDPoPProof,
			description:     "the DPoP proof is invalid or already used",
			wwwAuthenticate: `DPoP error="invalid_dpop_proof", algs="ML-DSA-65 ES256"`,
			apiCode:         errmodel.CodeSenderProofRequired,
		}
	}
}

// verifyRequestTokenDPoP extracts an Authorization token (Bearer or DPoP) and,
// when DPoP-bound, verifies its DPoP proof against targetURL.
func (s *Service) verifyRequestTokenDPoP(w http.ResponseWriter, r *http.Request, targetURL string) (token, scheme, jkt string, fail *dpopFailure, rawErr error) {
	token, isDPoP := jose.RequestToken(r)
	scheme = "Bearer"
	if isDPoP {
		scheme = "DPoP"
	}
	if token == "" {
		return "", scheme, "", &dpopFailure{
			oauthCode:   authflow.OAuthInvalidToken,
			description: "an access token is required",
		}, nil
	}
	if !isDPoP {
		return token, scheme, "", nil, nil
	}
	jkt, err := s.verifyDPoP(w, r, dpop.Check{URL: targetURL, AccessToken: token})
	if err != nil {
		f := classifyDPoPError(err, true)
		return token, scheme, "", &f, err
	}
	return token, scheme, jkt, nil, nil
}

// signInKey verifies the DPoP proof of an unauthenticated sign-in or refresh
// request (RFC 9449 §5), and records its key for the session the request issues
// or rotates. It never trusts an unverified Authorization header: an
// authenticated route's key comes only from withVerifiedDPoPKey after
// VerifyRequest has verified both the token and its DPoP proof.
func (s *Service) signInKey(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if len(r.Header.Values("DPoP")) == 0 {
		return r, true
	}
	jkt, err := s.verifyDPoP(w, r, dpop.Check{URL: s.requestURL(r)})
	if err != nil {
		f := classifyDPoPError(err, false)
		if f.unavailable {
			s.serverErr(w, "dpop_replay_unavailable", err)
			return r, false
		}
		w.Header().Set("WWW-Authenticate", f.wwwAuthenticate)
		s.fail(w, f.apiCode)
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

// requireSignInKey verifies the request's DPoP proof (when the route's own
// authenticator has not already verified a request credential) and refuses,
// before any work, a sign-in step that names no DPoP key: every session is
// bound, so a flow's first step (a password, a sign-up, a code) proves the
// key its session will be bound to, and no code, challenge or token is spent
// or minted for a key that never comes.
func requireSignInKey(s *Service, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, authed := verify.ClaimsFromContext(r.Context()); !authed {
			var ok bool
			r, ok = s.signInKey(w, r)
			if !ok {
				return
			}
		}
		if authflow.DPoPKey(r.Context()) == "" {
			w.Header().Set("WWW-Authenticate", `DPoP algs="ML-DSA-65 ES256"`)
			s.fail(w, errmodel.CodeSenderProofRequired)
			return
		}
		next.ServeHTTP(w, r)
	})
}

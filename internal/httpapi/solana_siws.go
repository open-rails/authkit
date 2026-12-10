package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/siws"
)

// siwsDomain is the domain bound into the SIWS message the wallet signs, the
// protocol's anti-phishing anchor: the frontend BaseURL host, else the issuer
// host. It comes from configuration only, never from a request header.
func siwsDomain(baseURL, issuer string) string {
	for _, raw := range []string{baseURL, issuer} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

func (s *Service) handleSolanaChallengePOST(w http.ResponseWriter, r *http.Request) {
	var req SolanaChallengeRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return
	}

	address := strings.TrimSpace(req.Address)
	if address == "" {
		s.fail(w, errmodel.CodeAddressRequired)
		return
	}
	if err := siws.ValidateAddress(address); err != nil {
		s.fail(w, errmodel.CodeInvalidAddress)
		return
	}

	if strings.TrimSpace(req.Username) != "" {
		if err := s.svc.ValidateUsername(req.Username); err != nil {
			s.writeError(w, err)
			return
		}
	}

	domain := siwsDomain(s.cfg.FrontendURL, s.cfg.Issuer)
	if domain == "" {
		s.serverErr(w, "challenge_failed", errors.New("authkit: no SIWS domain: FrontendURL has no host"))
		return
	}

	input, err := s.svc.GenerateSIWSChallenge(r.Context(), domain, address, req.Username)
	if err != nil {
		s.serverErr(w, "challenge_failed", err)
		return
	}
	s.writeSolanaChallenge(w, input)
}

// writeSolanaChallenge answers input as the message a wallet signs.
func (s *Service) writeSolanaChallenge(w http.ResponseWriter, input siws.SignInInput) {
	issuedAt, err := time.Parse(time.RFC3339Nano, input.IssuedAt)
	if err != nil {
		s.serverErr(w, "challenge_failed", err)
		return
	}
	writeJSON(w, http.StatusOK, SolanaChallenge{Nonce: input.Nonce, IssuedAt: issuedAt, Message: siws.ConstructMessage(input)})
}

func (s *Service) handleSolanaLoginPOST(w http.ResponseWriter, r *http.Request) {
	output, ok := s.decodeSIWSOutput(w, r)
	if !ok {
		return
	}

	out, err := s.svc.VerifySIWSAndLogin(r.Context(), output, nil)
	if err != nil {
		s.writeError(w, fallback(err, errmodel.CodeAuthenticationFailed))
		return
	}

	if out.Created && out.Kind == authflow.LoginSessionIssued {
		s.sendWelcomeAsync(out.UserID)
	}
	s.writeAuthResult(w, r, out, authExtras{})
}

const (
	welcomeMaxInflight = 16
	welcomeTimeout     = 15 * time.Second
)

func (s *Service) sendWelcomeAsync(userID string) bool {
	if s == nil || s.svc == nil || strings.TrimSpace(userID) == "" {
		return false
	}
	return s.dispatchWelcomeAsync(func(ctx context.Context) {
		s.svc.SendWelcome(ctx, userID)
	})
}

func (s *Service) dispatchWelcomeAsync(fn func(context.Context)) bool {
	s.welcomeMu.Lock()
	limit := s.welcomeMax
	if limit <= 0 {
		limit = welcomeMaxInflight
	}
	timeout := s.welcomeTimeout
	if timeout <= 0 {
		timeout = welcomeTimeout
	}
	if s.welcomeInflight >= limit {
		s.welcomeMu.Unlock()
		return false
	}
	s.welcomeInflight++
	s.welcomeMu.Unlock()
	go func() {
		defer func() {
			s.welcomeMu.Lock()
			s.welcomeInflight--
			s.welcomeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		fn(ctx)
	}()
	return true
}

// handleMeSolanaWalletPUT links the wallet a SIWS output proves, a new way to
// sign in, and answers the account's linked wallet.
func (s *Service) handleMeSolanaWalletPUT(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.newSignInMethodCaller(w, r)
	if !ok {
		return
	}
	output, ok := s.decodeSIWSOutput(w, r)
	if !ok {
		return
	}
	linked, err := s.svc.LinkSolanaWallet(r.Context(), claims.UserID, output)
	if err != nil {
		s.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, linked)
}

// decodeSIWSB64 decodes a base64 string, trying StdEncoding then RawURLEncoding —
// wallets vary in which they emit for the signature/message/public-key fields.
func decodeSIWSB64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// decodeSIWSOutput decodes the shared `{output:{account,signature,signedMessage}}`
// SIWS request body used by both the login and link handlers. On a decode failure
// it writes the appropriate 400 and returns ok=false (the caller just returns).
func (s *Service) decodeSIWSOutput(w http.ResponseWriter, r *http.Request) (siws.SignInOutput, bool) {
	var req SolanaSignInRequest
	if err := decodeJSON(r, &req); err != nil {
		s.fail(w, errmodel.CodeInvalidRequest)
		return siws.SignInOutput{}, false
	}
	signature, err := decodeSIWSB64(req.Output.Signature)
	if err != nil {
		s.fail(w, errmodel.CodeInvalidSignatureEncoding)
		return siws.SignInOutput{}, false
	}
	signedMessage, err := decodeSIWSB64(req.Output.SignedMessage)
	if err != nil {
		s.fail(w, errmodel.CodeInvalidMessageEncoding)
		return siws.SignInOutput{}, false
	}
	// Public key is optional and best-effort (the address is authoritative).
	var publicKey []byte
	if req.Output.Account.PublicKey != "" {
		publicKey, _ = decodeSIWSB64(req.Output.Account.PublicKey)
	}
	return siws.SignInOutput{
		Account:       siws.AccountInfo{Address: req.Output.Account.Address, PublicKey: publicKey},
		Signature:     signature,
		SignedMessage: signedMessage,
	}, true
}

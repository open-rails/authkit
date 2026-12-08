package engine

// External-identity login as ONE engine decision (ak#318): mapping a verified
// provider identity (OIDC / OAuth2) to a local account — the explicit link
// target, the already-linked account, or a fresh registration — and issuing
// the session. The C-2 rule lives here: a fresh identity is never linked to
// an existing account by its asserted email.

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
)

// CompleteExternalLogin resolves the identity to a user and signs it in.
// Resolution errors: ErrProviderAlreadyLinked, ErrProviderChangeRequiresUnlink,
// ErrAccountExistsLinkRequired, ErrRegistrationDisabled, ErrProviderLinkFailed,
// ErrUserCreationFailed. Session and MFA errors come from the shared login workflow.
func (s *Engine) CompleteExternalLogin(ctx context.Context, in authflow.ExternalLoginInput) (authflow.LoginOutcome, error) {
	userID, created, err := s.resolveExternalIdentity(ctx, in)
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	if in.Link != nil {
		return authflow.LoginOutcome{Kind: authflow.LoginProviderLinked, UserID: userID}, nil
	}
	link, err := s.q.UserProviderVerifiedLink(ctx, db.UserProviderVerifiedLinkParams{UserID: userID, Issuer: in.Identity.Issuer, Subject: in.Identity.Subject})
	if err != nil {
		return authflow.LoginOutcome{}, err
	}
	out, err := s.finishFirstFactor(ctx, loginProof{ProviderID: link.ProviderID, ProviderIssuer: in.Identity.Issuer, ProviderSubject: in.Identity.Subject, Version: link.CredentialVersion, AuthenticatedAt: time.Now().UTC(), ReturnTo: in.ReturnTo, Created: created, Input: loginSessionInput{UserID: userID, AuthMethods: []string{"oauth"}, Event: in.Event, Extra: map[string]any{"provider": in.Identity.Provider}, UserAgent: in.UserAgent, IP: in.IP}})
	if err == nil && created {
		s.SendWelcome(ctx, userID)
	}
	return out, err
}

// resolveExternalIdentity maps a verified provider identity to a local user
// without issuing a session: the explicit link target, the already-linked
// account, or a newly registered one (created reports the last case).
func (s *Engine) resolveExternalIdentity(ctx context.Context, in authflow.ExternalLoginInput) (userID string, created bool, err error) {
	id := in.Identity
	issuer := id.Issuer
	var emailPtr *string
	if e := strings.TrimSpace(id.Email); e != "" {
		emailPtr = &e
	}
	setUsername := func(userID, note string) {
		if strings.TrimSpace(id.PreferredUsername) == "" {
			return
		}
		if err := s.setProviderUsername(ctx, userID, issuer, id.Subject, id.PreferredUsername); err != nil {
			s.log.WarnContext(ctx, "authkit: setting the provider username failed; "+note, "user_id", userID, "issuer", issuer, "error", err)
		}
	}

	if in.Link != nil {
		if err := s.completeProviderLink(ctx, *in.Link, id, emailPtr); err != nil {
			return "", false, err
		}
		return in.Link.UserID, false, nil
	}
	uid, _, err := s.GetProviderLinkByIssuer(ctx, issuer, id.Subject)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", false, errmodel.Internal("provider_lookup", err)
	}
	if err == nil && uid != "" {
		setUsername(uid, "login succeeded, username not updated")
		return uid, false, nil
	}

	// Trust the IdP's email only when it is explicitly verified (ak#284).
	accountEmail := ""
	if id.EmailVerified {
		accountEmail = strings.TrimSpace(id.Email)
	}
	// C-2: never silently link a fresh provider identity to a pre-existing
	// local account by matching its asserted email — the user must sign in and
	// link the provider explicitly.
	if accountEmail != "" {
		u, err := s.getUserByEmail(ctx, accountEmail)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", false, errmodel.Internal("external_login_email_lookup", err)
		}
		if u != nil {
			return "", false, errmodel.ErrAccountExistsLinkRequired
		}
	}
	if s.cfg.Registration == iam.RegistrationModeClosed {
		return "", false, errmodel.ErrRegistrationDisabled
	}
	username, err := s.GenerateUsername(ctx)
	if err != nil {
		return "", false, err
	}
	u, err := s.registerAccount(ctx, accountRegistration{GeneratedUsername: true, User: newAccount{Email: accountEmail, Username: username, EmailVerified: accountEmail != ""}, Provider: &id, InviteToken: in.AccountInviteToken, Agreements: in.Agreements, IP: in.IP, UserAgent: in.UserAgent})
	if err != nil {
		return "", false, err
	}
	return u.ID, true, nil
}

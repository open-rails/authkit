package engine

// The caller's own profile (GET /me) as ONE engine projection (ak#318): one
// user-row read and one 2FA-settings read threaded through identity, contact
// state, linked providers, naming state and the security/step-up view.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/naming"
	"github.com/open-rails/authkit/internal/reqmemo"
)

// UserProfile builds the caller's profile. Errors: the user row is missing
// (stage "load_user"), or a store failure (stage "load_password",
// "load_providers").
func (s *Engine) UserProfile(ctx context.Context, in authflow.ProfileInput) (authflow.UserProfile, error) {
	u, err := s.getUserByID(ctx, in.UserID)
	if err != nil || u == nil {
		return authflow.UserProfile{}, stageErr("load_user", errOrUnauthorized(err))
	}
	user := publicUser(u, time.Now())
	if user.Username == "" {
		user.Username = strings.TrimSpace(in.ClaimsUsername)
	}
	solanaIssuer := s.solanaIssuer()

	var (
		wg           sync.WaitGroup
		rootRole     *iam.Role
		hasPassword  bool
		passErr      error
		links        []db.UserProvidersLinkedRow
		linksErr     error
		namingState  naming.State
		entitlements []string
	)
	wg.Add(5)
	go func() {
		defer wg.Done()
		if held, err := s.rootRoles(ctx, []string{u.ID}); err == nil && !held[u.ID].IsZero() {
			role := held[u.ID]
			rootRole = &role
		}
	}()
	go func() {
		defer wg.Done()
		hasPassword, passErr = s.HasPassword(ctx, u.ID)
	}()
	go func() {
		defer wg.Done()
		links, linksErr = s.q.UserProvidersLinked(ctx, db.UserProvidersLinkedParams{
			UserID:       u.ID,
			SolanaIssuer: solanaIssuer,
		})
	}()
	go func() {
		defer wg.Done()
		// A naming lookup failure leaves the zero state rather than failing the profile.
		namingState, _ = s.userNamingState(ctx, u.ID, u.LastRenamedAt)
	}()
	go func() {
		defer wg.Done()
		entitlements = s.listEntitlements(ctx, u.ID)
	}()
	wg.Wait()

	if passErr != nil {
		return authflow.UserProfile{}, stageErr("load_password", passErr)
	}
	if linksErr != nil {
		return authflow.UserProfile{}, stageErr("load_providers", linksErr)
	}
	providers := make([]authflow.LinkedProvider, 0, len(links))
	var solanaWallet *authflow.SolanaLinkedAccount
	for _, link := range links {
		if slug := deref(link.ProviderSlug); slug != "" && link.VerifiedAt != nil {
			providers = append(providers, authflow.LinkedProvider{Provider: slug, Email: link.EmailAtProvider, LinkedAt: link.CreatedAt})
		}
		if solanaWallet == nil && link.Issuer == solanaIssuer {
			solanaWallet = s.projectSolanaLinkedAccount(ctx, u.ID, link.Subject, link.VerifiedAt, link.Profile)
		}
	}
	return authflow.UserProfile{
		User:         user,
		RootRole:     rootRole,
		Entitlements: entitlements,
		HasPassword:  hasPassword,
		Providers:    providers,
		SolanaWallet: solanaWallet,
		Naming:       namingState,
	}, nil
}

// UserSecurity builds the caller's security view: the presented token's
// freshness, the step-up methods and the second factors, from one
// 2FA-settings read.
func (s *Engine) UserSecurity(ctx context.Context, in authflow.ProfileInput) (authflow.UserSecurity, error) {
	fresh := authflow.FreshAuth{StepUpRequiredForSensitiveActions: !in.StepUpSatisfied, AuthMethods: in.AuthMethods}
	if !in.AuthTime.IsZero() {
		at := in.AuthTime
		fresh.LastAuthenticatedAt = &at
		remaining := max(authflow.SensitiveActionFreshAuthWindow-time.Since(in.AuthTime), 0)
		fresh.StepUpRequiredInSeconds = int64((remaining + time.Second - time.Nanosecond) / time.Second)
	}
	if fresh.AuthMethods == nil {
		fresh.AuthMethods = []string{}
	}
	settings, err := s.Get2FASettings(ctx, in.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		settings, err = nil, nil
	}
	if err != nil {
		return authflow.UserSecurity{}, stageErr("load_2fa", err)
	}
	memo := reqmemo.From(ctx)
	required, hit := memo.MFA(in.UserID)
	if !hit {
		required, err = s.userRequiresMFA(ctx, s.pg, in.UserID)
		if err != nil {
			return authflow.UserSecurity{}, stageErr("load_mfa_policy", err)
		}
		memo.SetMFA(in.UserID, required)
	}
	methods, hasRPPasskey, err := s.stepUpMethodsWith(ctx, in.UserID, settings, required)
	if err != nil {
		return authflow.UserSecurity{}, stageErr("load_step_up_methods", err)
	}
	status := authflow.NewTwoFactorStatus(settings, s.TwoFactorMethods())
	status.Required = required
	if hasRPPasskey {
		status.PasskeysEnrolled = true
	} else {
		status.PasskeysEnrolled, err = s.holdsAnyPasskey(ctx, s.pg, in.UserID)
		if err != nil {
			return authflow.UserSecurity{}, stageErr("load_passkeys", err)
		}
	}
	return authflow.UserSecurity{
		FreshAuth:     fresh,
		StepUpMethods: methods,
		TwoFactor:     status,
	}, nil
}

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/open-rails/authkit/iam"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/reqmemo"
)

var errTwoFARequired = errmodel.E(errmodel.CodeTwoFARequired)

type mfaVerdict int

const (
	mfaAllow mfaVerdict = iota
	mfaRequireChallenge
	mfaRequireEnrollment
)

func (v mfaVerdict) err() error {
	switch v {
	case mfaRequireEnrollment:
		return iam.ErrTwoFAEnrollmentRequired
	case mfaRequireChallenge:
		return errTwoFARequired
	default:
		return nil
	}
}

// mfaPolicyState is the complete pure input to evaluateMFAPolicy across login,
// session refresh, and request verification.
type mfaPolicyState struct {
	TwoFactorEnabled bool
	Required         bool
	PolicyEnrolled   bool
	StatusEnabled    bool
	StatusSatisfied  bool
	AuthMethods      []string
}

// evaluateMFAPolicy is the single authoritative MFA policy decision matrix
// shared by login continuation, refresh rotation, session checks, and request
// authentication.
func evaluateMFAPolicy(st mfaPolicyState) mfaVerdict {
	if !st.TwoFactorEnabled {
		return mfaAllow
	}
	// A locally verified user-verifying passkey already supplies MFA proof.
	if hasAuthMethod(st.AuthMethods, "swk") && hasAuthMethod(st.AuthMethods, "mfa") {
		return mfaAllow
	}
	if st.Required {
		if !st.PolicyEnrolled {
			return mfaRequireEnrollment
		}
		if !policyMFAProof(st.AuthMethods) {
			return mfaRequireChallenge
		}
		return mfaAllow
	}
	if !st.StatusEnabled {
		return mfaAllow
	}
	if !st.StatusSatisfied {
		return mfaRequireEnrollment
	}
	if !hasAuthMethod(st.AuthMethods, "mfa") {
		return mfaRequireChallenge
	}
	return mfaAllow
}

func (s *Engine) hasStrongConfiguredFactor(settings *authflow.TwoFactorSettings) bool {
	if settings == nil {
		return false
	}
	for _, f := range settings.Factors {
		if strongFactorMethod(f.Method) && s.twoFactorMethodConfigured(iam.TwoFactorMethod(f.Method)) {
			return true
		}
	}
	return false
}

func (s *Engine) hasStrongConfiguredMethod(methods []string) bool {
	for _, method := range methods {
		if strongFactorMethod(method) && s.twoFactorMethodConfigured(iam.TwoFactorMethod(method)) {
			return true
		}
	}
	return false
}

func (s *Engine) mfaStatus(ctx context.Context, userID string) (authflow.MFAStatus, error) {
	settings, err := s.Get2FASettings(ctx, userID)
	return s.mfaStatusWith(settings, err)
}

// mfaStatusWith derives MFAStatus from an ALREADY-loaded Get2FASettings result
// (and its lookup error) instead of re-reading 2FA settings here (#228), so a
// caller that already read them — e.g. GET /me, which threads one Get2FASettings
// through MFAStatus, the step-up methods, and the step-up 2FA options — does not
// recompute the read. Behaviour matches MFAStatus exactly: a "no 2FA row" lookup
// (pgx.ErrNoRows) is the empty/disabled status, any other error propagates.
func (s *Engine) mfaStatusWith(settings *authflow.TwoFactorSettings, settingsErr error) (authflow.MFAStatus, error) {
	if errors.Is(settingsErr, pgx.ErrNoRows) {
		return authflow.MFAStatus{}, nil
	}
	if settingsErr != nil {
		return authflow.MFAStatus{}, settingsErr
	}
	return authflow.MFAStatus{
		Enabled:        settings.Enabled,
		Satisfied:      settings.Enabled && len(settings.Factors) > 0,
		AllowedMethods: s.TwoFactorMethods(),
	}, nil
}

// requireSessionMFAStateWith applies the session MFA gate using an ALREADY-COMPUTED
// MFAStatus (and its lookup error) instead of reading it here (#227), so a caller
// that already read MFA state — the refresh / login / 2FA-verify paths — does not
// recompute it. Behaviour matches requireSessionMFAState exactly: statusErr is only
// consulted once 2FA is enabled (when 2FA is globally Disabled the gate short-circuits
// and never looks at MFA state, so a lookup error there is intentionally ignored).
func (s *Engine) requireSessionMFAStateWith(ctx context.Context, userID string, authMethods []string, status authflow.MFAStatus, statusErr error) error {
	return s.requireSessionMFAStateOn(ctx, s.pg, userID, authMethods, status, statusErr)
}

func (s *Engine) requireSessionMFAStateOn(ctx context.Context, q db.DBTX, userID string, authMethods []string, status authflow.MFAStatus, statusErr error) error {
	if !s.TwoFactorEnabled() {
		return nil
	}
	if statusErr != nil {
		return statusErr
	}
	if hasAuthMethod(authMethods, "swk") && hasAuthMethod(authMethods, "mfa") {
		return nil
	}
	required, err := s.userRequiresMFA(ctx, q, userID)
	if err != nil {
		return err
	}
	var policyEnrolled bool
	if required {
		policyEnrolled, err = s.policyMFAEnrolled(ctx, q, userID)
		if err != nil {
			return err
		}
	}
	return evaluateMFAPolicy(mfaPolicyState{
		TwoFactorEnabled: true,
		Required:         required,
		PolicyEnrolled:   policyEnrolled,
		StatusEnabled:    status.Enabled,
		StatusSatisfied:  status.Satisfied,
		AuthMethods:      authMethods,
	}).err()
}

// A requirement is effective policy, not a delayed role mutation. Reading it
// live makes both existing sessions and subsequent logins see policy changes.
func (s *Engine) userRequiresMFA(ctx context.Context, q db.DBTX, userID string) (bool, error) {
	if !s.TwoFactorEnabled() {
		return false, nil
	}
	if s.requireMFAEnrollment() {
		return true, nil
	}
	checkRoles := len(s.mfaRequiredRoles()) > 0
	rows, err := db.New(q).UserMFAPolicy(ctx, db.UserMFAPolicyParams{CheckRoles: checkRoles, UserID: userID})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, pgx.ErrNoRows
	}
	if rows[0].MfaRequired {
		return true, nil
	}
	if !checkRoles {
		return false, nil
	}
	for _, r := range rows {
		if r.Persona != "" && r.Role != "" && s.assignedRoleRequiresMFA(ident.Persona(r.Persona), ident.RoleText(r.Role), r.CustomPermissions) {
			return true, nil
		}
	}
	return false, nil
}

// Trusted Go callers still cannot turn a pending human role into usable
// authority. Request authenticators additionally require a proven MFA session.
func (s *Engine) requireUserMFAEnrollment(ctx context.Context, q db.DBTX, userID string, resolvedGrants ...[]string) error {
	return s.requireUserMFAEnrollmentMemo(ctx, q, nil, userID, resolvedGrants...)
}

func (s *Engine) requireUserMFAEnrollmentMemo(ctx context.Context, q db.DBTX, memo *reqmemo.Memo, userID string, resolvedGrants ...[]string) error {
	required, ok := memo.MFA(userID)
	if !ok {
		var err error
		required, err = s.userRequiresMFA(ctx, q, userID)
		if err != nil {
			return err
		}
		memo.SetMFA(userID, required)
	}
	// Recheck the actual grants being returned: a concurrent role assignment
	// may have landed after the policy lookup above.
	if s.TwoFactorEnabled() {
		for _, grants := range resolvedGrants {
			required = required || s.groupSchemaOrDefault().RequiresMFA(grants)
		}
	}
	if !required {
		return nil
	}
	if usable, hit := memo.MFAEnrolled(userID); hit {
		if usable {
			return nil
		}
		return iam.ErrTwoFAEnrollmentRequired
	}
	usable, err := s.policyMFAEnrolled(ctx, q, userID)
	if err != nil {
		return err
	}
	memo.SetMFAEnrolled(userID, usable)
	if usable {
		return nil
	}
	return iam.ErrTwoFAEnrollmentRequired
}

// assignedRoleRequiresMFA reports whether a held role, read with its custom
// definition, needs MFA.
func (s *Engine) assignedRoleRequiresMFA(persona iam.Persona, role iam.Role, custom []string) bool {
	r, ok := s.groupSchemaOrDefault().AssignedRole(persona, role, custom)
	return ok && r.RequiresMFA
}

func (s *Engine) requireMFAForRoleAssignment(ctx context.Context, q db.DBTX, gid string, persona iam.Persona, subject iam.Subject, role iam.Role) error {
	// An application can never enroll a second factor.
	noMFA := ""
	if subject.Kind != iam.SubjectKindUser {
		noMFA = "an application"
	}
	return s.requireMFAHolder(ctx, q, groupTarget{ID: gid, Persona: persona}, role, noMFA)
}

// requireMFAHolder refuses a role that requires MFA for a holder that cannot
// enroll a second factor here, named by noMFA ("" for a native account).
func (s *Engine) requireMFAHolder(ctx context.Context, q db.DBTX, g groupTarget, role iam.Role, noMFA string) error {
	// #148/root-owner-MFA: RequiresMFA is inert when the deployment has no usable
	// 2FA (Mode == Disabled) — a fresh deployment must still be able to seed/assign
	// its root owner. Mirrors requireSessionMFAState's gate.
	if !s.TwoFactorEnabled() {
		return nil
	}
	needs, err := s.roleRequiresMFA(ctx, q, g, role)
	if err != nil || !needs {
		return err
	}
	if noMFA != "" {
		return fmt.Errorf("role %q requires MFA, which %s cannot hold: %w", role, noMFA, iam.ErrRoleNotAssignable)
	}
	// Assign the human's role now. Authentication and live authorization
	// enforce enrollment before its permissions can be used.
	return nil
}

func hasAuthMethod(methods []string, want string) bool {
	for _, method := range methods {
		if strings.EqualFold(strings.TrimSpace(method), want) {
			return true
		}
	}
	return false
}

func strongFactorMethod(method string) bool { return method == "totp" || method == "sms" }

func policyMFAProof(methods []string) bool {
	if !hasAuthMethod(methods, "mfa") {
		return false
	}
	for _, method := range []string{"swk", "totp", "sms", "backup_code", "device_key"} {
		if hasAuthMethod(methods, method) {
			return true
		}
	}
	return false
}

// Enrolled and configured is distinct from deliverable right now. An SMS
// outage cannot turn an enrolled account into a password-only setup account.
func (s *Engine) policyMFAEnrolled(ctx context.Context, source db.DBTX, userID string) (bool, error) {
	factors, err := db.New(source).MFAListFactorsByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, factor := range factors {
		if strongFactorMethod(factor.Method) && s.twoFactorMethodConfigured(iam.TwoFactorMethod(factor.Method)) {
			return true, nil
		}
	}
	if !s.PasskeysEnabled() {
		return false, nil
	}
	return s.holdsAnyPasskey(ctx, source, userID)
}

func policyFactorSettings(settings *authflow.TwoFactorSettings) *authflow.TwoFactorSettings {
	if settings == nil {
		return nil
	}
	out := *settings
	out.Factors = nil
	for _, factor := range settings.Factors {
		if strongFactorMethod(factor.Method) {
			out.Factors = append(out.Factors, factor)
		}
	}
	out.Enabled = len(out.Factors) > 0
	return &out
}

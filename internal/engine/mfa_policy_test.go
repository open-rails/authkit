package engine

import (
	"errors"
	"testing"

	"github.com/open-rails/authkit/iam"
)

func TestEvaluateMFAPolicy(t *testing.T) {
	cases := []struct {
		name        string
		state       mfaPolicyState
		wantVerdict mfaVerdict
		wantErr     error
	}{
		{
			name:        "two factor globally disabled allows everything",
			state:       mfaPolicyState{TwoFactorEnabled: false, Required: true, PolicyEnrolled: false, StatusEnabled: true, StatusSatisfied: false},
			wantVerdict: mfaAllow,
		},
		{
			name:        "uv passkey proof satisfies required policy even without other factors",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: false, AuthMethods: []string{"swk", "mfa"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "uv passkey proof satisfies optional policy",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: false, StatusEnabled: true, StatusSatisfied: false, AuthMethods: []string{"SWK", "MFA"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "swk alone without mfa does not bypass required enrollment",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: false, AuthMethods: []string{"swk"}},
			wantVerdict: mfaRequireEnrollment,
			wantErr:     iam.ErrTwoFAEnrollmentRequired,
		},
		{
			name:        "required and not enrolled demands enrollment",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: false, StatusEnabled: true, StatusSatisfied: true, AuthMethods: []string{"pwd"}},
			wantVerdict: mfaRequireEnrollment,
			wantErr:     iam.ErrTwoFAEnrollmentRequired,
		},
		{
			name:        "required and enrolled without mfa demands challenge",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd"}},
			wantVerdict: mfaRequireChallenge,
			wantErr:     errTwoFARequired,
		},
		{
			name:        "required and enrolled with weak email mfa demands challenge",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd", "email", "mfa"}},
			wantVerdict: mfaRequireChallenge,
			wantErr:     errTwoFARequired,
		},
		{
			name:        "required and enrolled with bare mfa without strong method demands challenge",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd", "mfa"}},
			wantVerdict: mfaRequireChallenge,
			wantErr:     errTwoFARequired,
		},
		{
			name:        "required and enrolled with totp+mfa allows",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd", "totp", "otp", "mfa"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "required and enrolled with sms+mfa allows",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd", "sms", "otp", "mfa"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "required and enrolled with backup_code+mfa allows",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"pwd", "backup_code", "otp", "mfa"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "required and enrolled with device_key+mfa allows",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: true, PolicyEnrolled: true, AuthMethods: []string{"device_key", "mfa"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "optional and user 2FA disabled allows password-only",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: false, StatusEnabled: false, AuthMethods: []string{"pwd"}},
			wantVerdict: mfaAllow,
		},
		{
			name:        "optional and user 2FA enabled but unsatisfied demands enrollment",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: false, StatusEnabled: true, StatusSatisfied: false, AuthMethods: []string{"pwd"}},
			wantVerdict: mfaRequireEnrollment,
			wantErr:     iam.ErrTwoFAEnrollmentRequired,
		},
		{
			name:        "optional and user 2FA satisfied without mfa demands challenge",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: false, StatusEnabled: true, StatusSatisfied: true, AuthMethods: []string{"pwd"}},
			wantVerdict: mfaRequireChallenge,
			wantErr:     errTwoFARequired,
		},
		{
			name:        "optional and user 2FA satisfied with email+mfa allows",
			state:       mfaPolicyState{TwoFactorEnabled: true, Required: false, StatusEnabled: true, StatusSatisfied: true, AuthMethods: []string{"pwd", "email", "otp", "mfa"}},
			wantVerdict: mfaAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateMFAPolicy(tc.state)
			if got != tc.wantVerdict {
				t.Fatalf("evaluateMFAPolicy(%+v) = %v, want %v", tc.state, got, tc.wantVerdict)
			}
			err := got.err()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("verdict.err() = %v, want nil", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("verdict.err() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

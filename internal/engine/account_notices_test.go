package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/helpers/message"
)

type failingSender struct {
	err error
}

func (f failingSender) Send(context.Context, message.Message) error { return f.err }
func (f failingSender) CheckHealth(context.Context) error           { return nil }

func TestNoticeErrorCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "email delivery failed",
			err:  fmt.Errorf("%w: smtp 550 mailbox unavailable for alice@example.com", errmodel.ErrEmailDeliveryFailed),
			want: errmodel.CodeEmailDeliveryFailed.String(),
		},
		{
			name: "sms delivery failed",
			err:  fmt.Errorf("%w: twilio 21211 invalid number 415.555.0199", errmodel.ErrSMSDeliveryFailed),
			want: errmodel.CodeSMSDeliveryFailed.String(),
		},
		{
			name: "email unavailable",
			err:  errmodel.ErrEmailUnavailable,
			want: errmodel.CodeEmailUnavailable.String(),
		},
		{
			name: "sms unavailable",
			err:  errmodel.ErrSMSUnavailable,
			want: errmodel.CodeSMSUnavailable.String(),
		},
		{
			name: "phone number not allowed",
			err:  errmodel.E(errmodel.CodePhoneNumberNotAllowed),
			want: errmodel.CodePhoneNumberNotAllowed.String(),
		},
		{
			name: "phone country not allowed",
			err:  errmodel.E(errmodel.CodePhoneCountryNotAllowed),
			want: errmodel.CodePhoneCountryNotAllowed.String(),
		},
		{
			name: "unknown error falls back safely",
			err:  errors.New("raw db error leaking victim@example.com"),
			want: "notice_failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := noticeErrorCode(tc.err); got != tc.want {
				t.Fatalf("noticeErrorCode(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestNoticeLogsClassifyErrorsWithoutLeakingProviderContent(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	email := "victim@example.com"
	phone := "+14155550199"
	rawEmailErr := errors.New("smtp 550 rejected victim@example.com code=918273 reset=https://app.example.com/reset?token=secret-reset-tok Bearer sk_live_secret")
	rawSMSErr := errors.New("twilio 21211 invalid To +14155550199 / (415) 555-0199 / 415.555.0199 code=482910")

	s := &Engine{
		log:   logger,
		email: failingSender{err: rawEmailErr},
		sms:   failingSender{err: rawSMSErr},
	}

	ctx := context.Background()
	s.notifyAccount(ctx, &db.User{ID: "u-1", Email: &email}, note{kind: iam.MessageNewSignIn})
	s.notifyAccount(ctx, &db.User{ID: "u-2", PhoneNumber: &phone}, note{kind: iam.MessageNewSignIn})
	s.notifyContactChanged("u-3", fmt.Errorf("%w: previous@example.com -> new@example.com", errmodel.ErrEmailDeliveryFailed))
	s.notifyContactChanged("u-4", errors.New("unexpected transport error for hidden@example.com"))
	s.sendAccountRegistrationInviteEmail(ctx, "invitee@example.com", "https://app.example.com/invite?token=invite-secret", time.Now().Add(time.Hour))

	label := "Laptop"
	s.notifyDeviceKeyEnrolled(ctx, &db.User{Email: &email}, iam.DeviceKey{Label: &label, CreatedAt: time.Now().UTC()})

	logged := buf.String()

	for _, want := range []string{
		"authkit: account notice failed",
		"authkit: contact-change notice to the previous address failed",
		"authkit: account-registration invite email failed; the inviter holds its URL",
		"authkit: device-key enrollment notice failed",
		"error_code=email_delivery_failed",
		"error_code=sms_delivery_failed",
		"error_code=notice_failed",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected log output to contain %q, got:\n%s", want, logged)
		}
	}

	for _, forbidden := range []string{
		"victim@example.com",
		"previous@example.com",
		"new@example.com",
		"hidden@example.com",
		"invitee@example.com",
		"+14155550199",
		"(415) 555-0199",
		"415.555.0199",
		"918273",
		"482910",
		"https://app.example.com/reset?token=secret-reset-tok",
		"https://app.example.com/invite?token=invite-secret",
		"smtp 550",
		"twilio 21211",
		"sk_live_secret",
		"unexpected transport error",
	} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("log output leaked sensitive provider content %q:\n%s", forbidden, logged)
		}
	}
}

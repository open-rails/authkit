package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/helpers/message"
)

type failingSender struct {
	err error
}

func (f failingSender) Send(context.Context, message.Message) error { return f.err }
func (f failingSender) CheckHealth(context.Context) error           { return nil }

func TestRedactDeliveryError(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		recipients []string
		forbidden  []string
		wantSubstr string
	}{
		{
			name:       "redacts smtp email address",
			err:        errors.New("550 5.1.1 User unknown: alice@example.com"),
			recipients: []string{"alice@example.com"},
			forbidden:  []string{"alice@example.com"},
			wantSubstr: "550 5.1.1 User unknown:",
		},
		{
			name:       "redacts uppercase email echoed in lowercase",
			err:        errors.New("recipient alice.smith@example.org rejected"),
			recipients: []string{"Alice.Smith@Example.org"},
			forbidden:  []string{"alice.smith@example.org", "Alice.Smith@Example.org"},
			wantSubstr: "rejected",
		},
		{
			name:       "redacts e164 and formatted phone numbers",
			err:        errors.New("twilio: invalid destination +15551234567 and (555) 987-6543 on 2026-12-20"),
			recipients: []string{"+15551234567"},
			forbidden:  []string{"+15551234567", "(555) 987-6543"},
			wantSubstr: "2026-12-20",
		},
		{
			name:       "redacts unknown provider-echoed email without explicit recipient",
			err:        errors.New("smtp bounce for bob+tag@sub.domain.net"),
			forbidden:  []string{"bob+tag@sub.domain.net"},
			wantSubstr: "[redacted-email]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactDeliveryError(tc.err, tc.recipients...)
			for _, bad := range tc.forbidden {
				if strings.Contains(strings.ToLower(got), strings.ToLower(bad)) {
					t.Fatalf("redacted error %q still contains %q", got, bad)
				}
			}
			if !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("redacted error %q missing expected context %q", got, tc.wantSubstr)
			}
		})
	}
}

func TestNotifyAccountAndContactChangedRedactRecipientPII(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	email := "victim@example.com"
	phone := "+14155550199"
	s := &Engine{
		log:   logger,
		email: failingSender{err: errors.New("smtp 550 mailbox unavailable for victim@example.com")},
		sms:   failingSender{err: errors.New("twilio 21211 invalid To number +14155550199")},
	}

	s.notifyAccount(context.Background(), &db.User{ID: "u-1", Email: &email}, note{kind: iam.MessageNewSignIn})
	s.notifyAccount(context.Background(), &db.User{ID: "u-2", PhoneNumber: &phone}, note{kind: iam.MessageNewSignIn})
	s.notifyContactChanged("u-3", errors.New("550 rejected previous@example.com -> new@example.com"), "previous@example.com", "new@example.com")

	logged := buf.String()
	for _, pii := range []string{"victim@example.com", "+14155550199", "previous@example.com", "new@example.com"} {
		if strings.Contains(logged, pii) {
			t.Fatalf("log output leaked PII %q:\n%s", pii, logged)
		}
	}
	if !strings.Contains(logged, "authkit: account notice failed") {
		t.Fatalf("expected account notice failure log, got:\n%s", logged)
	}
	if !strings.Contains(logged, "authkit: contact-change notice to the previous address failed") {
		t.Fatalf("expected contact-change failure log, got:\n%s", logged)
	}
}

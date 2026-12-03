package twilio

import (
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
)

func TestAccountNoticesRenderTheirFacts(t *testing.T) {
	at := time.Date(2026, 12, 2, 21, 30, 0, 0, time.UTC)
	for _, lang := range []string{"en", "es"} {
		for _, m := range []iam.SMSMessage{
			{Kind: iam.MessagePasswordChanged},
			{Kind: iam.MessageTwoFactorDisabled},
			{Kind: iam.MessageNewSignIn, SignIn: &iam.SignInNotice{At: at, IP: "192.0.2.7"}},
			{Kind: iam.MessageNewSignIn, SignIn: &iam.SignInNotice{At: at}},
			{Kind: iam.MessageDeletionRequested, Deletion: &iam.DeletionNotice{PurgeAt: at, SignInRestores: true}},
			{Kind: iam.MessageDeletionRequested, Deletion: &iam.DeletionNotice{PurgeAt: at}},
			{Kind: iam.MessageContactChanged, ContactChange: &iam.ContactChange{Field: iam.ContactPhone}},
		} {
			m.Language = lang
			body, err := smsTemplate("Example", m)
			if err != nil || !strings.HasPrefix(body, "Example: ") {
				t.Fatalf("%s %s: %q %v", lang, m.Kind, body, err)
			}
			if m.SignIn != nil && m.SignIn.IP != "" && (!strings.Contains(body, "192.0.2.7") || !strings.Contains(body, "2026-12-02 21:30 UTC")) {
				t.Fatalf("%s new sign-in omits its address or time: %s", lang, body)
			}
			if m.Deletion != nil && !strings.Contains(body, "2026-12-02 21:30 UTC") {
				t.Fatalf("%s deletion omits its purge date: %s", lang, body)
			}
		}
	}
}

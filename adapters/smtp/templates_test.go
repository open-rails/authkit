package smtp

import (
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
)

func TestDeviceApprovalUsesItsOwnCopy(t *testing.T) {
	c, err := emailTemplate("Example", iam.EmailMessage{Kind: iam.MessageVerification, Purpose: iam.PurposeDeviceKeyEnrollment, Code: "482916"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Subject, "Approve a sign-in device") || strings.Contains(c.Text, "Use this code to sign in") {
		t.Fatal("device enrollment is described as a sign-in")
	}
	if !strings.Contains(c.HTML, "<h1") || !strings.Contains(c.Text, "request a new code") {
		t.Fatal("missing event heading or expiry recovery")
	}
}

func TestOptionalLinkDoesNotRejectACodeMessage(t *testing.T) {
	c, err := emailTemplate("Example", iam.EmailMessage{Kind: iam.MessageVerification, Code: "482916", Link: "/verify-registration?token=sample"})
	if err != nil || !strings.Contains(c.Text, "482916") {
		t.Fatalf("code message rejected: %v", err)
	}
}

func TestAccountNoticesRenderTheirFacts(t *testing.T) {
	at := time.Date(2026, 12, 2, 21, 30, 0, 0, time.UTC)
	for _, lang := range []string{"en", "es"} {
		for _, m := range []iam.EmailMessage{
			{Kind: iam.MessagePasswordChanged},
			{Kind: iam.MessageTwoFactorDisabled},
			{Kind: iam.MessageNewSignIn, SignIn: &iam.SignInNotice{At: at, IP: "192.0.2.7", UserAgent: "Firefox <script>"}},
			{Kind: iam.MessageNewSignIn, SignIn: &iam.SignInNotice{At: at}},
			{Kind: iam.MessageDeletionRequested, Deletion: &iam.DeletionNotice{PurgeAt: at, SignInRestores: true}},
			{Kind: iam.MessageDeletionRequested, Deletion: &iam.DeletionNotice{PurgeAt: at}},
			{Kind: iam.MessageContactChanged, ContactChange: &iam.ContactChange{Field: iam.ContactPhone}},
		} {
			m.Language = lang
			c, err := emailTemplate("Example", m)
			if err != nil {
				t.Fatalf("%s %s: %v", lang, m.Kind, err)
			}
			if strings.Contains(c.Text, "{") || strings.Contains(c.HTML, "<script>") {
				t.Fatalf("%s %s left a placeholder or unescaped text: %s", lang, m.Kind, c.Text)
			}
			if m.SignIn != nil && m.SignIn.IP != "" && (!strings.Contains(c.Text, "192.0.2.7") || !strings.Contains(c.Text, "2026-12-02 21:30 UTC")) {
				t.Fatalf("%s new sign-in omits its address or time: %s", lang, c.Text)
			}
			if m.Deletion != nil && !strings.Contains(c.Text, "2026-12-02 21:30 UTC") {
				t.Fatalf("%s deletion omits its purge date: %s", lang, c.Text)
			}
		}
	}
}

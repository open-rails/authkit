package critical_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/helpers/message"
)

// TestCriticalMessages covers what AuthKit hands Deps.Email and Deps.SMS: a
// message.Message each, which the outbox records as the host's sender would
// receive it.
func TestCriticalMessages(t *testing.T) {
	t.Parallel()
	t.Run("AK-J54-C01_a_password_reset_is_one_sensitive_message_to_the_exact_address_on_file", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		const phone = "+12025550179"
		p, err := f.auth.Users().Create(t.Context(), iam.NewUser{Phone: phone, PhoneVerified: true, Username: "sensitivereset", Password: authtest.Password})
		noError(t, err)
		before := len(f.out.Messages("", ""))
		f.call(t, "POST", "/password/reset/request", "", map[string]string{"identifier": strings.ToUpper(u.Email)}).want(t, http.StatusAccepted, "")
		f.call(t, "POST", "/password/reset/request", "", map[string]string{"identifier": phone}).want(t, http.StatusAccepted, "")
		sent := f.out.Messages("", "")[before:]
		if len(sent) != 2 {
			t.Fatalf("two reset requests sent %d messages", len(sent))
		}
		for i, want := range []message.Recipient{{UserID: u.ID, Email: u.Email}, {UserID: p.ID, Phone: phone}} {
			m := sent[i].Sent
			if m.To != want || m.Category != "authkit.password_reset" || !m.Sensitive || m.Link == nil || m.Code() != "" || sent[i].Token == "" {
				t.Fatalf("reset %d went to %+v as %q (sensitive %t, link %v), want %+v", i, m.To, m.Category, m.Sensitive, m.Link, want)
			}
			if expires := expiresAt(t, m); expires.Before(time.Now().Add(50*time.Minute)) || expires.After(time.Now().Add(61*time.Minute)) {
				t.Fatalf("reset %d expires at %s, want in an hour", i, expires)
			}
		}
		if got := sent[0].Sent.Value("username"); u.Username == "" || got != u.Username {
			t.Fatalf("reset names username %q", got)
		}
		f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": sent[0].Token, "new_password": "Sensitive-reset-password-7"}).want(t, http.StatusNoContent, "")
	})
	t.Run("AK-J54-C02_every_code_or_access_link_is_sensitive_and_names_the_account_and_a_notice_is_not_sensitive", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		session := f.signIn(t, u)
		const changed = "sensitive-changed@example.com"
		challenge := challengeOf(t, f.call(t, "PUT", "/me/email", session.AccessToken, map[string]string{"email": changed}))
		f.confirmCode(t, "/verify/confirm", session.AccessToken, codeProof{f.out.Last(t, iam.MessageVerification, changed), challenge}).want(t, http.StatusNoContent, "")
		challengeOf(t, f.call(t, "POST", "/passwordless/start", "", map[string]string{"identifier": changed, "mode": "login"}))
		notice := f.out.Last(t, iam.MessageContactChanged, u.Email).Sent
		if notice.To != (message.Recipient{UserID: u.ID, Email: u.Email}) || notice.Sensitive || notice.Link != nil || notice.Code() != "" || !strings.Contains(notice.Body, changed) {
			t.Fatalf("contact change notice: %+v", notice)
		}
		// A host rendering its own words reads the facts by key; the default
		// rendering shows none of them.
		if notice.Value("contact") != "email" || notice.Value("old_address") != u.Email || notice.Value("new_address") != changed || len(notice.Shown()) != 0 {
			t.Fatalf("contact change fields: %+v", notice.Fields)
		}
		for i, purpose := range []string{"contact_change", "passwordless_login"} {
			code := f.out.Messages(iam.MessageVerification, changed)[i].Sent
			if code.Value("purpose") != purpose || code.Value("code") != code.Code() || expiresAt(t, code).Before(time.Now()) || len(code.Shown()) != 1 {
				t.Fatalf("code %d fields: %+v", i, code.Fields)
			}
		}
		sent := f.out.Messages("", "")
		if len(sent) != 3 {
			t.Fatalf("a change of email and a code sign-in sent %d messages, want 3", len(sent))
		}
		for _, m := range sent {
			secret := m.Sent.Code() != "" || m.Sent.Link != nil
			if m.Sent.Sensitive != secret || m.Sent.To.UserID != u.ID || m.Sent.Category != m.Kind.Category() {
				t.Fatalf("%s to %s: sensitive %t with a code or link %t, for %q", m.Sent.Category, m.To, m.Sent.Sensitive, secret, m.Sent.To.UserID)
			}
		}
	})
}

// expiresAt is m's expires_at field.
func expiresAt(t *testing.T, m message.Message) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, m.Value("expires_at"))
	if err != nil {
		t.Fatalf("%s expires_at %q: %v", m.Category, m.Value("expires_at"), err)
	}
	return at
}

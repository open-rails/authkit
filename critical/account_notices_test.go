package critical_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/password"
	"github.com/open-rails/helpers/message"
)

// noticeKinds are the messages that tell an account of a change already made.
var noticeKinds = []iam.MessageKind{iam.MessagePasswordChanged, iam.MessageTwoFactorDisabled, iam.MessageNewSignIn,
	iam.MessageDeletionRequested, iam.MessageContactChanged}

// refuseNotices is a host email sender that refuses the account notices.
type refuseNotices struct{ message.Sender }

func (r refuseNotices) Send(ctx context.Context, m message.Message) error {
	if slices.ContainsFunc(noticeKinds, func(k iam.MessageKind) bool { return m.Category == k.Category() }) {
		return errors.New("refused " + m.Category)
	}
	return r.Sender.Send(ctx, m)
}

// notices fails unless exactly want messages of kind went to to, each of its
// category, naming its account, not Sensitive and carrying no code, link,
// token or shown field, and returns them.
func (f *fixture) notices(t *testing.T, kind iam.MessageKind, to string, want int) []authtest.Message {
	t.Helper()
	got := f.out.Messages(kind, to)
	if len(got) != want {
		t.Fatalf("%d %s messages to %s, want %d", len(got), kind, to, want)
	}
	for _, m := range got {
		if m.Code != "" || m.Link != "" || m.Token != "" || m.Sensitive || m.Sent.Category != kind.Category() || m.UserID == "" || len(m.Sent.Shown()) != 0 {
			t.Fatalf("%s notice: %+v", kind, m)
		}
	}
	return got
}

// noticeTime is m's time field key.
func noticeTime(t *testing.T, m authtest.Message, key string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, m.Sent.Value(key))
	if err != nil {
		t.Fatalf("%s %s %q: %v", m.Sent.Category, key, m.Sent.Value(key), err)
	}
	return at
}

// browser is a new browser's device cookie, issued by a failed sign-in as
// by any sign-in route's answer.
func (f *fixture) browser(t *testing.T) string {
	t.Helper()
	probe := f.call(t, "POST", "/password/login", "", map[string]string{"identifier": "new-browser-probe@example.com", "password": "invalid-password"})
	probe.want(t, http.StatusUnauthorized, "invalid_credentials")
	var sent []string
	for _, cookie := range (&http.Response{Header: probe.header}).Cookies() {
		if cookie.Value != "" && cookie.MaxAge >= 0 {
			sent = append(sent, cookie.Name+"="+cookie.Value)
		}
	}
	if len(sent) == 0 {
		t.Fatal("server did not issue the new device's opaque cookie")
	}
	return strings.Join(sent, "; ")
}

// signInFrom signs in with a password from the browser holding cookie.
func (f *fixture) signInFrom(t *testing.T, cookie, identifier, userID string) iam.TokenSet {
	t.Helper()
	r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "", map[string]string{"identifier": identifier, "password": authtest.Password},
		http.Header{"Cookie": {cookie}, "User-Agent": {"critical-browser"}})
	noError(t, err)
	return tokensFrom(t, r, userID)
}

func wantContactChange(t *testing.T, m authtest.Message, channel, contact, value string) {
	t.Helper()
	if m.Channel != channel || m.Sent.Value("contact") != contact || m.Sent.Value("old_address") != m.To || m.Sent.Value("new_address") != value {
		t.Fatalf("contact_changed = %+v, want %s %s %q", m.Sent, channel, contact, value)
	}
}

func TestCriticalAccountNotices(t *testing.T) {
	t.Parallel()
	t.Run("AK-J53-C01_each_account_notice_goes_once_to_the_account_with_no_secret_by_SMS_only_without_email_and_a_refused_send_keeps_the_change", func(t *testing.T) {
		f := mfaFixture(t, iam.TwoFactorOptional)
		u := f.user(t)
		session := f.signIn(t, u)
		u.Password = "Notice-changed-password-1"
		f.call(t, "PUT", "/me/password", session.AccessToken, map[string]string{"new_password": u.Password}).want(t, http.StatusNoContent, "")
		if got := f.notices(t, iam.MessagePasswordChanged, u.Email, 1)[0]; got.UserID != u.ID || got.Sent.Value("username") != u.Username {
			t.Fatalf("password notice = %+v", got.Sent)
		}
		f.call(t, "POST", "/password/reset/request", "", map[string]string{"identifier": u.Email}).want(t, http.StatusAccepted, "")
		reset := f.out.Last(t, iam.MessagePasswordReset, u.Email)
		u.Password = "Notice-reset-password-2"
		f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": reset.Token, "new_password": u.Password}).want(t, http.StatusNoContent, "")
		f.notices(t, iam.MessagePasswordChanged, u.Email, 2)
		u.Password = "Notice-host-password-3"
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Password: &u.Password})
		noError(t, err)
		f.notices(t, iam.MessagePasswordChanged, u.Email, 3)

		// Two-factor off, at once or by removing the last factor; with none
		// left, turning it off again tells nobody.
		_, created := f.totp(t, f.signIn(t, u).AccessToken)
		f.call(t, "DELETE", "/me/2fa", factorSession(t, created, u.ID).AccessToken, nil).want(t, http.StatusNoContent, "")
		f.notices(t, iam.MessageTwoFactorDisabled, u.Email, 1)
		_, created = f.totp(t, f.signIn(t, u).AccessToken)
		session = factorSession(t, created, u.ID)
		f.call(t, "DELETE", "/me/2fa/factors/"+created.Factor.ID, session.AccessToken, nil).want(t, http.StatusNoContent, "")
		f.notices(t, iam.MessageTwoFactorDisabled, u.Email, 2)
		f.call(t, "DELETE", "/me/2fa", session.AccessToken, nil).want(t, http.StatusNoContent, "")
		f.notices(t, iam.MessageTwoFactorDisabled, u.Email, 2)

		// SMS only for an account without email.
		const phone, both = "+12025550163", "+12025550164"
		changed := "Notice-phone-password-4"
		p, err := f.auth.Users().Create(t.Context(), iam.NewUser{Phone: phone, PhoneVerified: true, Username: "noticephoneonly", Password: authtest.Password})
		noError(t, err)
		_, err = f.auth.Users().Update(t.Context(), iam.SystemIdentity(), p.ID, iam.UserUpdate{Password: &changed})
		noError(t, err)
		if sms := f.notices(t, iam.MessagePasswordChanged, phone, 1)[0]; sms.Channel != "sms" || sms.UserID != p.ID {
			t.Fatalf("phone-only notice = %+v", sms)
		}
		b, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: "notice-both@example.com", EmailVerified: true, Phone: both, PhoneVerified: true,
			Username: "noticeboth", Password: authtest.Password})
		noError(t, err)
		_, err = f.auth.Users().Update(t.Context(), iam.SystemIdentity(), b.ID, iam.UserUpdate{Password: &changed})
		noError(t, err)
		f.notices(t, iam.MessagePasswordChanged, "notice-both@example.com", 1)
		f.notices(t, iam.MessagePasswordChanged, both, 0)

		// A sender that refuses the notices fails none of the changes.
		g := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) { d.Email = refuseNotices{d.Email} }))
		noError(t, g.auth.Start(context.Background()))
		v := g.user(t)
		session = g.signIn(t, v)
		v.Password = "Refused-notice-password-5"
		g.call(t, "PUT", "/me/password", session.AccessToken, map[string]string{"new_password": v.Password}).want(t, http.StatusNoContent, "")
		g.call(t, "DELETE", "/me", g.signIn(t, v).AccessToken, nil).want(t, http.StatusNoContent, "")
		deleted, err := g.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(v.ID))
		noError(t, err)
		if deleted.DeletedAt == nil {
			t.Fatal("a refused deletion notice undid the deletion")
		}
	})
	t.Run("AK-J53-C02_a_contact_change_by_the_account_the_host_or_staff_and_a_phone_removal_tell_the_replaced_address", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		session := f.signIn(t, u)
		moved := "notice-self-moved@example.com"
		challenge := challengeOf(t, f.call(t, "PUT", "/me/email", session.AccessToken, map[string]string{"email": moved}))
		f.confirmCode(t, "/verify/confirm", session.AccessToken, codeProof{f.out.Last(t, iam.MessageVerification, moved), challenge}).want(t, http.StatusNoContent, "")
		wantContactChange(t, f.notices(t, iam.MessageContactChanged, u.Email, 1)[0], "email", "email", moved)
		hostMoved := "notice-host-moved@example.com"
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Email: &hostMoved})
		noError(t, err)
		wantContactChange(t, f.notices(t, iam.MessageContactChanged, moved, 1)[0], "email", "email", hostMoved)
		f.notices(t, iam.MessageContactChanged, hostMoved, 0)

		operator := f.user(t)
		authtest.GrantRole(t, f.auth, iam.RootGroup(), iam.UserSubject(operator.ID), f.roles.Root.Owner)
		staff := f.identity(t, f.signIn(t, operator).AccessToken)
		phone, replaced := "+12025550165", "+12025550166"
		p, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: "notice-phone@example.com", EmailVerified: true, Phone: phone, PhoneVerified: true,
			Username: "noticephone", Password: authtest.Password})
		noError(t, err)
		_, err = f.auth.Users().Update(t.Context(), staff, p.ID, iam.UserUpdate{Phone: &replaced})
		noError(t, err)
		wantContactChange(t, f.notices(t, iam.MessageContactChanged, phone, 1)[0], "sms", "phone", replaced)
		owner := f.signIn(t, authtest.User{User: p, Email: "notice-phone@example.com", Password: authtest.Password})
		f.call(t, "DELETE", "/me/phone", owner.AccessToken, nil).want(t, http.StatusNoContent, "")
		wantContactChange(t, f.notices(t, iam.MessageContactChanged, replaced, 1)[0], "sms", "phone", "")
	})
	t.Run("AK-J53-C03_a_new_browser_tells_the_account_but_the_registering_browser_a_known_one_an_address_and_an_imported_accounts_first_tell_nobody", func(t *testing.T) {
		f := newFixture(t)
		const address = "notice-registered@example.com"
		first := f.browser(t)
		r, err := f.requestHeaders(t.Context(), "POST", "/register", "", map[string]string{"identifier": address, "username": "noticeregistered", "password": authtest.Password},
			http.Header{"Cookie": {first}})
		noError(t, err)
		challenge := challengeOf(t, r)
		r, err = f.requestHeaders(t.Context(), "POST", "/verify/confirm", "", map[string]string{"challenge": challenge, "code": f.out.Last(t, iam.MessageVerification, address).Code},
			http.Header{"Cookie": {first}})
		noError(t, err)
		signedUp(t, r)
		u, err := f.auth.Users().Get(t.Context(), iam.UserByEmail(address))
		noError(t, err)
		f.signInFrom(t, first, address, u.ID)
		f.notices(t, iam.MessageNewSignIn, address, 0)

		second := f.browser(t)
		f.signInFrom(t, second, address, u.ID)
		n := f.notices(t, iam.MessageNewSignIn, address, 1)[0]
		if n.Sent.Value("ip") != "127.0.0.1" || n.Sent.Value("user_agent") != "critical-browser" || time.Since(noticeTime(t, n, "signed_in_at")) > time.Minute {
			t.Fatalf("new sign-in notice = %+v", n.Sent)
		}
		f.signInFrom(t, second, address, u.ID)
		tokensFrom(t, f.call(t, "POST", "/password/login", "", map[string]string{"identifier": address, "password": authtest.Password}), u.ID)
		f.notices(t, iam.MessageNewSignIn, address, 1)

		hash, err := password.HashArgon2id(t.Context(), authtest.Password)
		noError(t, err)
		const importedAddress = "notice-imported@example.com"
		res, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{Email: importedAddress, Username: "noticeimported",
			PasswordHash: &iam.PasswordHash{Hash: hash, Algo: iam.HashArgon2id}}}, iam.ImportOptions{})
		noError(t, err)
		if res.Inserted != 1 {
			t.Fatalf("import result: %+v", res)
		}
		imported, err := f.auth.Users().Get(t.Context(), iam.UserByEmail(importedAddress))
		noError(t, err)
		f.signInFrom(t, f.browser(t), importedAddress, imported.ID)
		f.notices(t, iam.MessageNewSignIn, importedAddress, 0)
		f.signInFrom(t, f.browser(t), importedAddress, imported.ID)
		f.notices(t, iam.MessageNewSignIn, importedAddress, 1)
	})
	t.Run("AK-J53-C04_a_deletion_tells_the_account_when_it_is_erased_and_whether_signing_in_restores_it", func(t *testing.T) {
		f := newFixture(t)
		noError(t, f.auth.Start(context.Background()))
		u := f.user(t)
		f.call(t, "DELETE", "/me", f.signIn(t, u).AccessToken, nil).want(t, http.StatusNoContent, "")
		deleted, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		n := f.notices(t, iam.MessageDeletionRequested, u.Email, 1)[0]
		if deleted.DeletedAt == nil || !noticeTime(t, n, "purge_at").Equal(deleted.DeletedAt.Add(30*24*time.Hour).Truncate(time.Second)) || n.Sent.Value("sign_in_restores") != "true" {
			t.Fatalf("self-deletion notice = %+v, deleted at %v", n.Sent, deleted.DeletedAt)
		}
		// Staff's deletion is not undone by signing in; a repeat tells nobody.
		v := f.user(t)
		for range 2 {
			results, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{v.ID})
			noError(t, err)
			if len(results) != 1 || results[0].Err != nil {
				t.Fatalf("delete: %+v", results)
			}
		}
		if n := f.notices(t, iam.MessageDeletionRequested, v.Email, 1)[0]; n.Sent.Value("sign_in_restores") != "false" || noticeTime(t, n, "purge_at").IsZero() {
			t.Fatalf("staff deletion notice = %+v", n.Sent)
		}
	})
}

package critical_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/adapters/captcha"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/password"
	"golang.org/x/crypto/bcrypt"
)

func TestForcedPasswordResetFlow(t *testing.T) {
	t.Parallel()
	const leakedPassword = "BreachedPassword#2026!"
	const freshPassword = "BrandNewUniquePassword#9918!"

	f := newFixture(t,
		authtest.WithDeps(func(d *authkit.Deps) {
			d.PasswordBreachChecker = func(_ context.Context, candidate string) (bool, error) {
				return candidate == leakedPassword, nil
			}
		}),
	)

	// 1. Account with password + email, signed in with a password session.
	withEmail := f.user(t)
	pwdTokens := f.signIn(t, withEmail)

	// 2. Account with password and NO email (simulates the ~420 legacy accounts without email).
	noEmailUser, err := f.auth.Users().Create(t.Context(), iam.NewUser{
		Username: "noemailacct",
		Password: authtest.Password,
	})
	noError(t, err)

	// 3. Soft-deleted passworded account in recovery window — must ALSO be flagged
	// so restoring it cannot unlock a breached password.
	softDeleted, err := f.auth.Users().Create(t.Context(), iam.NewUser{
		Email:         "soft-deleted-pwd@example.com",
		Username:      "softdeletedpwd",
		Password:      authtest.Password,
		EmailVerified: true,
	})
	noError(t, err)
	_, err = f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{softDeleted.ID})
	noError(t, err)

	// 4. Passwordless account (email-only / wallet-only) — must never be flagged.
	passwordless, err := f.auth.Users().Create(t.Context(), iam.NewUser{
		Email:         "passwordless-only@example.com",
		Username:      "passwordlessonly",
		EmailVerified: true,
	})
	noError(t, err)

	// Non-system identity cannot invoke tenant-wide forced reset.
	if _, err := f.auth.Users().RequirePasswordResetForAll(t.Context(), iam.UserIdentity(withEmail.ID)); err == nil {
		t.Fatal("non-system caller should not be allowed to run RequirePasswordResetForAll")
	}

	// Bulk flag every passworded account (including soft-deleted) and end active password sessions.
	flagged, err := f.auth.Users().RequirePasswordResetForAll(t.Context(), iam.SystemIdentity())
	noError(t, err)
	if flagged < 3 {
		t.Fatalf("expected at least 3 flagged passworded accounts (including soft-deleted), got %d", flagged)
	}

	// Existing password session's refresh token must immediately fail.
	f.call(t, "POST", "/token", "", map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": *pwdTokens.RefreshToken,
	}).want(t, http.StatusUnauthorized, "invalid_token")

	// Existing password session must fail live session check (CheckSession).
	if live, err := f.auth.Sessions().List(t.Context(), withEmail.ID); err != nil {
		t.Fatal(err)
	} else if len(live) != 0 {
		t.Fatalf("expected 0 live password sessions after RequirePasswordResetForAll, got %d", len(live))
	}

	// Wrong password on flagged account -> invalid_credentials and NO reset email dispatched.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   "wrong-password-123",
	}).want(t, http.StatusUnauthorized, "invalid_credentials")
	if msgs := f.out.Messages(iam.MessagePasswordReset, withEmail.Email); len(msgs) != 0 {
		t.Fatalf("wrong password should not dispatch reset email; got %d", len(msgs))
	}

	// Correct password on flagged account WITH email -> NOT signed in, dispatches normal reset email once.
	res := f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   withEmail.Password,
	})
	res.want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if !strings.Contains(string(res.body), "For your security, please choose a new password. We've sent you an email.") {
		t.Fatalf("unexpected forced-reset response body: %s", res.body)
	}
	if live, err := f.auth.Sessions().List(t.Context(), withEmail.ID); err != nil || len(live) != 0 {
		t.Fatalf("flagged login must not create a session; live=%d err=%v", len(live), err)
	}
	resetMsgs := f.out.Messages(iam.MessagePasswordReset, withEmail.Email)
	if len(resetMsgs) != 1 {
		t.Fatalf("expected exactly 1 password reset email, got %d", len(resetMsgs))
	}

	// Immediate retry respects per-user email cooldown (no inbox bombing) while returning the same UX message.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   withEmail.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, withEmail.Email)); got != 1 {
		t.Fatalf("cooldown should suppress duplicate reset emails; got %d", got)
	}

	// Correct password on flagged account WITHOUT email -> contact support message, zero emails sent.
	noEmailRes := f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": noEmailUser.Username,
		"password":   authtest.Password,
	})
	noEmailRes.want(t, http.StatusUnauthorized, "password_reset_support_required")
	if !strings.Contains(strings.ToLower(string(noEmailRes.body)), "contact support") {
		t.Fatalf("expected contact support message for emailless user: %s", noEmailRes.body)
	}

	// Extract reset token from the dispatched reset link fragment (#...&token=<token>).
	parsedLink, err := url.Parse(resetMsgs[0].Link)
	noError(t, err)
	fragVals, err := url.ParseQuery(parsedLink.Fragment)
	noError(t, err)
	resetToken := fragVals.Get("token")
	if resetToken == "" {
		t.Fatalf("reset email link missing token fragment: %s", resetMsgs[0].Link)
	}

	// Reset confirmation rejects reusing the old password WITHOUT burning the token.
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{
		"token":        resetToken,
		"new_password": withEmail.Password,
	}).want(t, http.StatusBadRequest, "password_reused")

	// Reset confirmation rejects a known breached password WITHOUT burning the token.
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{
		"token":        resetToken,
		"new_password": leakedPassword,
	}).want(t, http.StatusBadRequest, "password_compromised")

	// Reset confirmation accepts a fresh uncompromised password and clears the flag!
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{
		"token":        resetToken,
		"new_password": freshPassword,
	}).want(t, http.StatusNoContent, "")

	// User can now sign in with the new password.
	tokensFrom(t, f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   freshPassword,
	}), withEmail.ID)

	// Passwordless account was never affected: passwordless sign-in works normally.
	f.call(t, "POST", "/passwordless/start", "", map[string]string{
		"identifier": *passwordless.Email,
		"mode":       "code",
	}).want(t, http.StatusAccepted, "")
}

func TestFlaggedAccountBlockedFromEmailChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	u := f.user(t)

	// Sign in via passwordless (simulates Google/Apple/wallet session on a dual-factor account).
	var startResp struct {
		Challenge string `json:"challenge"`
	}
	rStart := f.call(t, "POST", "/passwordless/start", "", map[string]string{
		"identifier": u.Email,
		"mode":       "code",
	})
	rStart.want(t, http.StatusAccepted, "")
	decode(t, rStart.body, &startResp)
	msg := f.out.Last(t, iam.MessageVerification, u.Email)
	oauthLikeTokens := tokensFrom(t, f.call(t, "POST", "/passwordless/confirm", "", map[string]string{
		"identifier": u.Email,
		"challenge":  startResp.Challenge,
		"code":       msg.Code,
	}), u.ID)

	// Flag the account's password as requiring reset (ends 'pwd' sessions, leaves non-'pwd' sessions alive!).
	flagTrue := true
	_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{
		PasswordResetRequired: &flagTrue,
	})
	noError(t, err)

	// Non-password session is STILL alive and can access /me and refresh...
	f.call(t, "GET", "/me", oauthLikeTokens.AccessToken, nil).want(t, http.StatusOK, "")

	// ...but MUST NOT be able to change email address until the password reset is done!
	f.call(t, "PUT", "/me/email", oauthLikeTokens.AccessToken, map[string]string{
		"email": "attacker-takeover@example.com",
	}).want(t, http.StatusUnauthorized, "password_reset_required")
}

func TestImportCarriesPasswordResetRequired(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	legacyHash, err := password.HashArgon2id(t.Context(), authtest.Password)
	noError(t, err)

	const email = "legacy-flagged@example.com"
	res, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{
		ID:                    "01960000-0000-7000-8000-000000000401",
		Email:                 email,
		Username:              "legacyflagged",
		PasswordHash:          &iam.PasswordHash{Hash: legacyHash, Algo: iam.HashArgon2id},
		PasswordResetRequired: true,
	}}, iam.ImportOptions{})
	noError(t, err)
	if res.Inserted != 1 {
		t.Fatalf("expected 1 inserted user, got %+v", res)
	}

	// Wrong password gets generic invalid_credentials (no reset email).
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": email,
		"password":   "wrong-pass-99",
	}).want(t, http.StatusUnauthorized, "invalid_credentials")

	// Right password triggers password_reset_email_sent and dispatches reset link.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": email,
		"password":   authtest.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")

	msg := f.out.Last(t, iam.MessagePasswordReset, email)
	parsed, err := url.Parse(msg.Link)
	noError(t, err)
	frag, err := url.ParseQuery(parsed.Fragment)
	noError(t, err)
	tok := frag.Get("token")

	// Reusing the imported breached password is rejected.
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{
		"token":        tok,
		"new_password": authtest.Password,
	}).want(t, http.StatusBadRequest, "password_reused")

	// Completing reset with a fresh password clears the flag.
	const newPass = "PostMigrationFresh#2026!"
	f.call(t, "POST", "/password/reset/confirm", "", map[string]string{
		"token":        tok,
		"new_password": newPass,
	}).want(t, http.StatusNoContent, "")

	// Re-running ImportMerge with the old legacy hash + PasswordResetRequired=true must NOT re-flag the user!
	mergeRes, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{
		ID:                    "01960000-0000-7000-8000-000000000401",
		Email:                 email,
		Username:              "legacyflagged",
		PasswordHash:          &iam.PasswordHash{Hash: legacyHash, Algo: iam.HashArgon2id},
		PasswordResetRequired: true,
	}}, iam.ImportOptions{OnConflict: iam.ImportMerge})
	noError(t, err)
	if mergeRes.Merged != 1 {
		t.Fatalf("expected 1 merged user, got %+v", mergeRes)
	}

	// User can still sign in with their new password!
	tokensFrom(t, f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": email,
		"password":   newPass,
	}), "01960000-0000-7000-8000-000000000401")

	// A second legacy user imported WITHOUT the reset flag who signs in with
	// their legacy bcrypt password (triggering opportunistic bcrypt->argon2id
	// rehash, while reset_completed_at stays NULL) MUST still be flagged and
	// have their password session revoked when ImportMerge carries
	// PasswordResetRequired=true.
	bcryptBytes, err := bcrypt.GenerateFromPassword([]byte(authtest.Password), bcrypt.MinCost)
	noError(t, err)
	bcryptHash := string(bcryptBytes)
	const rehashEmail = "legacy-rehashed@example.com"
	const rehashID = "01960000-0000-7000-8000-000000000402"
	res2, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{
		ID:           rehashID,
		Email:        rehashEmail,
		Username:     "legacyrehashed",
		PasswordHash: &iam.PasswordHash{Hash: bcryptHash, Algo: iam.HashBcrypt},
	}}, iam.ImportOptions{})
	noError(t, err)
	if res2.Inserted != 1 {
		t.Fatalf("expected 1 inserted user, got %+v", res2)
	}
	rehashTokens := tokensFrom(t, f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": rehashEmail,
		"password":   authtest.Password,
	}), rehashID)

	mergeRehash, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{
		ID:                    rehashID,
		Username:              "legacyrehashed",
		PasswordHash:          &iam.PasswordHash{Hash: bcryptHash, Algo: iam.HashBcrypt},
		PasswordResetRequired: true,
	}}, iam.ImportOptions{OnConflict: iam.ImportMerge})
	noError(t, err)
	if mergeRehash.Merged != 1 {
		t.Fatalf("expected 1 merged user, got %+v", mergeRehash)
	}

	// Existing password session must be revoked immediately by ImportMerge.
	f.call(t, "POST", "/token", "", map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": *rehashTokens.RefreshToken,
	}).want(t, http.StatusUnauthorized, "invalid_token")

	// Signing in again with the legacy password triggers forced reset email.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": rehashEmail,
		"password":   authtest.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
}

func TestPasswordLoginAdaptiveCaptchaAfterIPFailures(t *testing.T) {
	t.Parallel()
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.PostForm.Get("response") {
		case "valid-token":
			fmt.Fprint(w, `{"success":true,"hostname":"shop.example.com"}`)
		default:
			fmt.Fprint(w, `{"success":false}`)
		}
	}))
	t.Cleanup(siteverify.Close)

	verifier, err := captcha.New(captcha.Config{
		Provider:  captcha.Turnstile,
		SiteKey:   "site-key",
		Secret:    "site-secret",
		VerifyURL: siteverify.URL,
		Hostnames: []string{"shop.example.com"},
	})
	noError(t, err)

	// Configure ONLY LoginCaptcha (leaving Captcha nil) so signup and
	// passwordless stay completely CAPTCHA-free while /password/login asks for
	// CAPTCHA adaptively after 5 IP failures within 15 minutes.
	f := newFixture(t,
		behindProxy(map[string]config.RateLimit{
			"password_login":        {Limit: 20, Window: time.Hour},
			"password_login_failed": {Limit: 1000, Window: 15 * time.Minute},
		}),
		authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) { tn.NoRateLimits = false })
		}),
		authtest.WithDeps(func(d *authkit.Deps) { d.LoginCaptcha = verifier }),
	)

	// GET /capabilities exposes login_captcha while keeping captcha=null.
	var caps struct {
		Captcha      *iam.CaptchaWidget `json:"captcha"`
		LoginCaptcha *iam.CaptchaWidget `json:"login_captcha"`
	}
	capsRes := f.call(t, "GET", "/capabilities", "", nil)
	capsRes.want(t, http.StatusOK, "")
	decode(t, capsRes.body, &caps)
	if caps.Captcha != nil {
		t.Fatalf("expected capabilities.captcha == nil when only LoginCaptcha is set, got %+v", caps.Captcha)
	}
	if caps.LoginCaptcha == nil || caps.LoginCaptcha.SiteKey != "site-key" {
		t.Fatalf("expected capabilities.login_captcha to expose site-key, got %+v", caps.LoginCaptcha)
	}

	u := f.user(t)
	attackerIP := "198.51.100.99"

	// Passwordless start requires NO captcha when only LoginCaptcha is configured.
	f.from(t, attackerIP, "/passwordless/start", map[string]string{
		"identifier": u.Email,
		"mode":       "code",
	}).want(t, http.StatusAccepted, "")

	// First 5 failed logins across distinct accounts do not require CAPTCHA yet.
	for i := 1; i <= 5; i++ {
		f.from(t, attackerIP, "/password/login", map[string]string{
			"identifier": fmt.Sprintf("spray_%d@example.com", i),
			"password":   "wrong-password",
		}).want(t, http.StatusUnauthorized, "invalid_credentials")
	}

	// 6th attempt from the same IP without captcha_token -> 400 captcha_required even with valid creds!
	f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier": u.Email,
		"password":   u.Password,
	}).want(t, http.StatusBadRequest, "captcha_required")

	// Bad captcha_token -> 400 captcha_failed.
	f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier":    u.Email,
		"password":      u.Password,
		"captcha_token": "bad-token",
	}).want(t, http.StatusBadRequest, "captcha_failed")

	// Valid captcha_token -> succeeds!
	tokensFrom(t, f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier":    u.Email,
		"password":      u.Password,
		"captcha_token": "valid-token",
	}), u.ID)

	// Successful login must NOT clear the per-IP failure counter (prevents burner-account bypass).
	f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier": u.Email,
		"password":   u.Password,
	}).want(t, http.StatusBadRequest, "captcha_required")

	// A clean IP is completely unaffected and needs no captcha on first login.
	tokensFrom(t, f.from(t, "198.51.100.123", "/password/login", map[string]string{
		"identifier": u.Email,
		"password":   u.Password,
	}), u.ID)
}

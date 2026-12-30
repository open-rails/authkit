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

	"github.com/jackc/pgx/v5"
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

	// 4. Banned passworded account — must NOT leak ban/reset state or send email
	// when someone submits a wrong password.
	bannedFlagged, err := f.auth.Users().Create(t.Context(), iam.NewUser{
		Email:         "banned-flagged@example.com",
		Username:      "bannedflagged",
		Password:      authtest.Password,
		EmailVerified: true,
	})
	noError(t, err)
	noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), bannedFlagged.ID, iam.Ban{}))

	// 5. Passwordless account (email-only / wallet-only) — must never be flagged.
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

	// Bulk flag every passworded account (including soft-deleted & banned) and end active password sessions.
	flagged, err := f.auth.Users().RequirePasswordResetForAll(t.Context(), iam.SystemIdentity())
	noError(t, err)
	if flagged < 4 {
		t.Fatalf("expected at least 4 flagged passworded accounts (including soft-deleted and banned), got %d", flagged)
	}

	// 6. Unflagged active account created after bulk reset — wrong password must
	// still return generic invalid_credentials and zero emails.
	unflagged := f.user(t)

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

	// Unflagged account + wrong password -> generic invalid_credentials, 0 emails.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": unflagged.Email,
		"password":   "wrong-password-123",
	}).want(t, http.StatusUnauthorized, "invalid_credentials")
	if msgs := f.out.Messages(iam.MessagePasswordReset, unflagged.Email); len(msgs) != 0 {
		t.Fatalf("unflagged wrong password should not dispatch reset email; got %d", len(msgs))
	}

	// Banned + flagged + wrong password -> generic invalid_credentials, 0 emails.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": *bannedFlagged.Email,
		"password":   "wrong-password-123",
	}).want(t, http.StatusUnauthorized, "invalid_credentials")
	if msgs := f.out.Messages(iam.MessagePasswordReset, *bannedFlagged.Email); len(msgs) != 0 {
		t.Fatalf("banned flagged wrong password should not dispatch reset email; got %d", len(msgs))
	}
	// Banned + flagged + right password -> user_banned, 0 emails.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": *bannedFlagged.Email,
		"password":   authtest.Password,
	}).want(t, http.StatusUnauthorized, "user_banned")
	if msgs := f.out.Messages(iam.MessagePasswordReset, *bannedFlagged.Email); len(msgs) != 0 {
		t.Fatalf("banned flagged right password should not dispatch reset email; got %d", len(msgs))
	}

	// Soft-deleted + flagged + wrong password -> generic invalid_credentials, 0 emails.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": *softDeleted.Email,
		"password":   "wrong-password-123",
	}).want(t, http.StatusUnauthorized, "invalid_credentials")
	if msgs := f.out.Messages(iam.MessagePasswordReset, *softDeleted.Email); len(msgs) != 0 {
		t.Fatalf("soft-deleted flagged wrong password should not dispatch reset email; got %d", len(msgs))
	}
	// Soft-deleted + flagged + right password -> password_reset_required, 0 emails.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": *softDeleted.Email,
		"password":   authtest.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_required")
	if msgs := f.out.Messages(iam.MessagePasswordReset, *softDeleted.Email); len(msgs) != 0 {
		t.Fatalf("soft-deleted flagged right password should not dispatch reset email; got %d", len(msgs))
	}

	// Owner decision (2026-12-28): Wrong password on live flagged account WITH email
	// -> NOT signed in, returns password_reset_email_sent, dispatches reset email once.
	res := f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   "wrong-password-123",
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

	// Verify 15-minute per-account email cooldown TTL was recorded in ephemeral_kv.
	var cooldownSeconds float64
	err = f.pool.QueryRow(t.Context(),
		"SELECT EXTRACT(EPOCH FROM (expires_at - NOW())) FROM "+pgx.Identifier{f.schema, "ephemeral_kv"}.Sanitize()+" WHERE key = $1",
		"forced_reset:email:"+withEmail.ID,
	).Scan(&cooldownSeconds)
	noError(t, err)
	if cooldownSeconds < 14*60 || cooldownSeconds > 16*60 {
		t.Fatalf("expected ~15m (900s) forced-reset email cooldown TTL, got %.1fs", cooldownSeconds)
	}

	// 2nd wrong-password attempt within 15 min returns password_reset_email_sent without sending a 2nd email.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   "another-wrong-password",
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, withEmail.Email)); got != 1 {
		t.Fatalf("15m cooldown should suppress duplicate reset emails on wrong password; got %d", got)
	}

	// Correct password within 15 min also returns password_reset_email_sent without signing in or sending a 2nd email.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": withEmail.Email,
		"password":   withEmail.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, withEmail.Email)); got != 1 {
		t.Fatalf("15m cooldown should suppress duplicate reset emails on correct password; got %d", got)
	}
	if live, err := f.auth.Sessions().List(t.Context(), withEmail.ID); err != nil || len(live) != 0 {
		t.Fatalf("flagged login with right password must not create a session; live=%d err=%v", len(live), err)
	}

	// Flagged account WITHOUT email + wrong password -> contact support message, zero new emails sent.
	beforeNoEmailMsgs := len(f.out.Messages(iam.MessagePasswordReset, ""))
	noEmailWrongRes := f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": noEmailUser.Username,
		"password":   "wrong-password-123",
	})
	noEmailWrongRes.want(t, http.StatusUnauthorized, "password_reset_support_required")
	if !strings.Contains(strings.ToLower(string(noEmailWrongRes.body)), "contact support") {
		t.Fatalf("expected contact support message for emailless user on wrong password: %s", noEmailWrongRes.body)
	}
	if got := len(f.out.Messages(iam.MessagePasswordReset, "")); got != beforeNoEmailMsgs {
		t.Fatalf("expected 0 new reset emails for emailless user, got %d (before=%d)", got, beforeNoEmailMsgs)
	}

	// Flagged account WITHOUT email + correct password -> contact support message, zero new emails sent.
	noEmailRes := f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": noEmailUser.Username,
		"password":   authtest.Password,
	})
	noEmailRes.want(t, http.StatusUnauthorized, "password_reset_support_required")
	if !strings.Contains(strings.ToLower(string(noEmailRes.body)), "contact support") {
		t.Fatalf("expected contact support message for emailless user: %s", noEmailRes.body)
	}
	if got := len(f.out.Messages(iam.MessagePasswordReset, "")); got != beforeNoEmailMsgs {
		t.Fatalf("expected 0 new reset emails for emailless user on right password, got %d (before=%d)", got, beforeNoEmailMsgs)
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

	// Owner decision (2026-12-28): Wrong password on live imported flagged
	// account still triggers password_reset_email_sent and dispatches reset link.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": email,
		"password":   "wrong-pass-99",
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, email)); got != 1 {
		t.Fatalf("expected 1 reset email on wrong password for imported flagged account, got %d", got)
	}

	// Right password within 15m cooldown returns password_reset_email_sent without sending a duplicate email.
	f.call(t, "POST", "/password/login", "", map[string]string{
		"identifier": email,
		"password":   authtest.Password,
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, email)); got != 1 {
		t.Fatalf("expected 15m cooldown to suppress duplicate reset email, got %d", got)
	}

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

func TestForcedPasswordResetWrongPasswordTriggersAdaptiveCaptcha(t *testing.T) {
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

	f := newFixture(t,
		behindProxy(map[string]config.RateLimit{
			"password_login":        {Limit: 30, Window: time.Hour},
			"password_login_failed": {Limit: 1000, Window: 15 * time.Minute},
		}),
		authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) { tn.NoRateLimits = false })
		}),
		authtest.WithDeps(func(d *authkit.Deps) { d.LoginCaptcha = verifier }),
	)

	flagged := f.user(t)
	flagTrue := true
	_, err = f.auth.Users().Update(t.Context(), iam.SystemIdentity(), flagged.ID, iam.UserUpdate{
		PasswordResetRequired: &flagTrue,
	})
	noError(t, err)

	// Also import an account with HashLegacyResetRequired to verify unverifiable
	// legacy-reset-required hashes also trigger forced reset + count IP failures.
	const legacyResetEmail = "legacy-crypt-reset@example.com"
	res, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{
		ID:           "01960000-0000-7000-8000-000000000499",
		Email:        legacyResetEmail,
		Username:     "legacycryptreset",
		PasswordHash: &iam.PasswordHash{Hash: "reset-required", Algo: iam.HashLegacyResetRequired},
	}}, iam.ImportOptions{})
	noError(t, err)
	if res.Inserted != 1 {
		t.Fatalf("expected 1 inserted legacy-reset-required user, got %+v", res)
	}

	// 5 wrong-password attempts against a flagged account from one IP return
	// password_reset_email_sent (sending only 1 email due to 15m cooldown),
	// AND each counts toward the per-IP failure counter.
	attackerIP := "203.0.113.77"
	for i := 1; i <= 5; i++ {
		f.from(t, attackerIP, "/password/login", map[string]string{
			"identifier": flagged.Email,
			"password":   fmt.Sprintf("wrong-pass-%d", i),
		}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	}
	if got := len(f.out.Messages(iam.MessagePasswordReset, flagged.Email)); got != 1 {
		t.Fatalf("expected exactly 1 reset email across 5 attempts within 15m cooldown, got %d", got)
	}

	// 6th attempt from the same IP without captcha_token -> 400 captcha_required.
	f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier": flagged.Email,
		"password":   flagged.Password,
	}).want(t, http.StatusBadRequest, "captcha_required")

	// Valid captcha_token passes CAPTCHA and still returns password_reset_email_sent
	// without dispatching an extra email during cooldown.
	f.from(t, attackerIP, "/password/login", map[string]string{
		"identifier":    flagged.Email,
		"password":      "still-wrong",
		"captcha_token": "valid-token",
	}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	if got := len(f.out.Messages(iam.MessagePasswordReset, flagged.Email)); got != 1 {
		t.Fatalf("expected still 1 reset email during 15m cooldown, got %d", got)
	}

	// Correct-password attempts on a flagged account from a clean IP do NOT
	// increment the wrong-password failure counter (no CAPTCHA after 5 retries).
	legitIP := "203.0.113.88"
	for range 6 {
		f.from(t, legitIP, "/password/login", map[string]string{
			"identifier": flagged.Email,
			"password":   flagged.Password,
		}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	}

	// HashLegacyResetRequired account on a clean IP also triggers forced reset
	// email and counts toward IP failures (5 attempts -> 6th needs CAPTCHA).
	legacyIP := "203.0.113.99"
	for i := 1; i <= 5; i++ {
		f.from(t, legacyIP, "/password/login", map[string]string{
			"identifier": legacyResetEmail,
			"password":   fmt.Sprintf("any-pass-%d", i),
		}).want(t, http.StatusUnauthorized, "password_reset_email_sent")
	}
	if got := len(f.out.Messages(iam.MessagePasswordReset, legacyResetEmail)); got != 1 {
		t.Fatalf("expected 1 reset email for legacy-reset-required user, got %d", got)
	}
	f.from(t, legacyIP, "/password/login", map[string]string{
		"identifier": legacyResetEmail,
		"password":   "attempt-6",
	}).want(t, http.StatusBadRequest, "captcha_required")
}

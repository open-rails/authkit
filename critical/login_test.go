package critical_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/password"
)

// Serial: it shares Redis and times password checks against each other.
func TestCriticalPasswordAdmission(t *testing.T) {
	t.Run("AK-J04-C04_device_proof_cannot_move_accounts_or_replay", func(t *testing.T) {
		g := deviceFixture(t)
		u := g.user(t)
		other := g.user(t)
		g.signIn(t, u)
		step, _ := g.deviceStep(t, u)
		proof := g.out.Last(t, iam.MessageNewDeviceCode, u.Email)
		g.call(t, "POST", "/device-verification/confirm", "", map[string]string{"user_id": other.ID, "challenge": step.Challenge, "code": proof.Code}).want(t, http.StatusUnauthorized, "invalid_challenge")
		wrong := "0" + proof.Code[1:]
		if wrong == proof.Code {
			wrong = "1" + proof.Code[1:]
		}
		g.call(t, "POST", "/device-verification/confirm", "", map[string]string{"user_id": u.ID, "challenge": step.Challenge, "code": wrong}).want(t, http.StatusUnauthorized, "invalid_code")
		body := map[string]string{"user_id": u.ID, "challenge": step.Challenge, "code": proof.Code}
		tokensFrom(t, g.call(t, "POST", "/device-verification/confirm", "", body), u.ID)
		g.call(t, "POST", "/device-verification/confirm", "", body).want(t, http.StatusUnauthorized, "invalid_challenge")
	})
	t.Run("AK-J04-C08_account_state_shows_only_after_the_password_is_proved", func(t *testing.T) {
		g := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) {
				tn.RateLimits["password_login"] = config.RateLimit{Limit: 1000, Window: time.Hour}
			})
		}))
		banned, err := g.auth.Users().Create(t.Context(), iam.NewUser{Email: "banned-state@example.com", Phone: "+12025550181", Username: "bannedstate", Password: authtest.Password, EmailVerified: true, PhoneVerified: true})
		noError(t, err)
		noPassword, err := g.auth.Users().Create(t.Context(), iam.NewUser{Email: "no-password-state@example.com", Phone: "+12025550182", Username: "nopasswordstate", EmailVerified: true, PhoneVerified: true})
		noError(t, err)
		unproven, err := g.auth.Users().Create(t.Context(), iam.NewUser{Email: "unproven-state@example.com", Username: "unprovenstate"})
		noError(t, err)
		until := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
		noError(t, g.auth.Users().Ban(t.Context(), iam.SystemIdentity(), banned.ID, iam.Ban{Until: &until}))
		noError(t, g.auth.Users().Ban(t.Context(), iam.SystemIdentity(), noPassword.ID, iam.Ban{}))
		login := func(identifier, password string) response {
			return g.call(t, "POST", "/password/login", "", map[string]string{"identifier": identifier, "password": password})
		}
		for _, identifier := range []string{*banned.Email, banned.Username, *banned.Phone, *noPassword.Email, noPassword.Username, *noPassword.Phone, *unproven.Email, unproven.Username} {
			refused := login(identifier, "wrong-password")
			refused.want(t, http.StatusUnauthorized, "invalid_credentials")
			var env iam.ErrorEnvelope
			if decode(t, refused.body, &env); env.Error.Metadata != nil {
				t.Fatalf("wrong password for %s answered metadata %v", identifier, env.Error.Metadata)
			}
		}
		for _, identifier := range []string{*banned.Email, banned.Username, *banned.Phone} {
			refused := login(identifier, authtest.Password)
			refused.want(t, http.StatusUnauthorized, "user_banned")
			var env iam.ErrorEnvelope
			if decode(t, refused.body, &env); env.Error.Metadata["until"] != until.Format(time.RFC3339) {
				t.Fatalf("ban until %s answered metadata %v", until.Format(time.RFC3339), env.Error.Metadata)
			}
		}
		// An answer that skips the password check comes many times sooner, on
		// either side: for the account's state or for a missing account.
		identifiers := []string{"missing-state@example.com", *banned.Email, *noPassword.Email, *unproven.Email}
		fastest := map[string]time.Duration{}
		for range 5 {
			for _, identifier := range identifiers {
				start := time.Now()
				login(identifier, "wrong-password").want(t, http.StatusUnauthorized, "invalid_credentials")
				if took := time.Since(start); fastest[identifier] == 0 || took < fastest[identifier] {
					fastest[identifier] = took
				}
			}
		}
		for _, identifier := range identifiers[1:] {
			if fastest[identifier] < fastest[identifiers[0]]/4 || fastest[identifiers[0]] < fastest[identifier]/4 {
				t.Fatalf("wrong password for %s answered in %s, for a missing account in %s", identifier, fastest[identifier], fastest[identifiers[0]])
			}
		}
	})
	t.Run("AK-J04-C10_password_budget_is_per_address_so_no_stranger_locks_an_account_out", func(t *testing.T) {
		// The shipped limits, with three passwords per client address.
		g := newFixture(t, behindProxy(map[string]config.RateLimit{"password_login": {Limit: 3, Window: time.Hour}}),
			authtest.WithConfig(func(c *authkit.Config) { config.Tune(c, func(tn *config.Tuning) { tn.NoRateLimits = false }) }))
		u := g.user(t)
		login := func(address, identifier, password string) response {
			return g.from(t, address, "/password/login", map[string]string{"identifier": identifier, "password": password})
		}
		// Strangers guess from many addresses, each its own /64: every guess
		// is only wrong, and the owner still signs in by email and username.
		for i := range 30 {
			login(fmt.Sprintf("2001:db8:%x::1", i+1), u.Email, "wrong-password").want(t, http.StatusUnauthorized, "invalid_credentials")
		}
		tokensFrom(t, login("198.51.100.40", u.Email, u.Password), u.ID)
		tokensFrom(t, login("198.51.100.41", u.Username, u.Password), u.ID)

		// The guessing address alone is refused, whichever accounts it named
		// and its right password too.
		for _, identifier := range []string{u.Email, "first@example.com", "different@example.com"} {
			login("203.0.113.40", identifier, "wrong-password").want(t, http.StatusUnauthorized, "invalid_credentials")
		}
		login("203.0.113.40", u.Email, u.Password).want(t, http.StatusTooManyRequests, "rate_limited")
		tokensFrom(t, login("198.51.100.42", u.Email, u.Password), u.ID)

		// An IPv6 client is its /64.
		for i := range 3 {
			login(fmt.Sprintf("2001:db8:40:1::%x", i+1), u.Email, "wrong-password").want(t, http.StatusUnauthorized, "invalid_credentials")
		}
		login("2001:db8:40:1:ffff:ffff:ffff:ffff", u.Email, u.Password).want(t, http.StatusTooManyRequests, "rate_limited")
		tokensFrom(t, login("2001:db8:40:2::1", u.Email, u.Password), u.ID)
	})
}

func TestCriticalUnprovenPasswordSignIn(t *testing.T) {
	t.Parallel()
	hash, err := password.HashArgon2id(t.Context(), authtest.Password)
	noError(t, err)
	// An imported account's contact is unproven: it signs in by password,
	// and stays unproven.
	f := newFixture(t)
	for _, imported := range []iam.ImportUser{
		{Email: "imported-login@example.com", Username: "importedemail"},
		{Phone: "+12025550178", Username: "importedphone"},
	} {
		t.Run(imported.Username, func(t *testing.T) {
			imported.PasswordHash = &iam.PasswordHash{Hash: hash, Algo: iam.HashArgon2id}
			result, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{imported}, iam.ImportOptions{})
			noError(t, err)
			if result.Inserted != 1 {
				t.Fatalf("import result: %+v", result)
			}
			u, err := f.auth.Users().Get(t.Context(), iam.UserByUsername(imported.Username))
			noError(t, err)
			identifier := imported.Email
			if identifier == "" {
				identifier = imported.Phone
			}
			f.call(t, "POST", "/password/login", "", map[string]string{"identifier": identifier, "password": "wrong-password"}).want(t, http.StatusUnauthorized, "invalid_credentials")
			live, err := f.auth.Sessions().List(t.Context(), u.ID)
			noError(t, err)
			if len(live) != 0 || len(f.out.Messages(iam.MessageVerification, identifier)) != 0 {
				t.Fatal("wrong password created a session or requested verification")
			}
			tokens := tokensFrom(t, f.call(t, "POST", "/password/login", "", map[string]string{"identifier": identifier, "password": authtest.Password}), u.ID)
			f.call(t, "GET", "/me", tokens.AccessToken, nil).want(t, http.StatusOK, "")
			if len(f.out.Messages(iam.MessageVerification, identifier)) != 0 {
				t.Fatal("unproven password sign-in requested verification")
			}
			u, err = f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
			noError(t, err)
			if u.EmailVerified || u.PhoneVerified {
				t.Fatal("password sign-in fabricated contact proof")
			}
		})
	}
}

type deviceStep struct {
	UserID    string `json:"user_id"`
	Challenge string `json:"challenge"`
}

func deviceFixture(t *testing.T) *fixture {
	return newFixture(t, authtest.WithConfig(func(c *authkit.Config) { config.Tune(c, func(tn *config.Tuning) { tn.NewDevicesPerAccount = 1 }) }))
}
func (f *fixture) deviceStep(t *testing.T, u authtest.User) (deviceStep, string) {
	t.Helper()
	// A cookieless native client is deliberately recognized by its address.
	// Present a distinct browser's server-issued device cookie with this
	// account's password. The cookie itself grants nothing.
	cookie := f.browser(t)
	r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "", map[string]string{"identifier": u.Email, "password": u.Password}, http.Header{"Cookie": {cookie}})
	noError(t, err)
	r.want(t, http.StatusOK, "")
	var result struct {
		Status string        `json:"status"`
		Tokens *iam.TokenSet `json:"token_set"`
		Step   deviceStep    `json:"device_verification"`
	}
	decode(t, r.body, &result)
	if result.Status != "device_verification_required" || result.Tokens != nil || result.Step.UserID != u.ID || result.Step.Challenge == "" {
		t.Fatalf("new-device proof was bypassed: %s", r.body)
	}
	return result.Step, cookie
}

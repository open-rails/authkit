package critical_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/httpapi"
	"github.com/open-rails/authkit/internal/testclock"
	"github.com/open-rails/authkit/naming"
)

func (f *fixture) register(t *testing.T, address, name string) response {
	t.Helper()
	return f.call(t, "POST", "/register", "", map[string]string{"identifier": address, "username": name, "password": authtest.Password})
}

// registered is the code a pending sign-up sent to address.
func (f *fixture) registered(t *testing.T, address, name string) codeProof {
	t.Helper()
	challenge := challengeOf(t, f.register(t, address, name))
	return codeProof{f.out.Last(t, iam.MessageVerification, address), challenge}
}

// PostgreSQL owns ephemeral expiry. This changes only the clock input of
// proofs in this journey's isolated schema; all outcomes are observed through
// public requests, never by asserting an internal table representation.
func (f *fixture) expireProofs(t *testing.T) {
	t.Helper()
	_, err := f.pool.Exec(t.Context(), "UPDATE "+pgx.Identifier{f.schema, "ephemeral_kv"}.Sanitize()+" SET expires_at = statement_timestamp() - interval '1 second'")
	noError(t, err)
}

func TestCriticalRegistration(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t.Run("unproven_password_sign_in_keeps_new_registrations_pending", func(t *testing.T) {
		g := newFixture(t)
		for i, address := range []string{"pending-unproven@example.com", "+12025550179"} {
			name := fmt.Sprintf("pendingunproven%d", i)
			g.register(t, address, name).want(t, http.StatusAccepted, "")
			_, err := g.auth.User(t.Context(), iam.UserByUsername(name))
			if !errors.Is(err, iam.ErrUserNotFound) {
				t.Fatalf("registration created an account before proof: %v", err)
			}
			r := g.call(t, "POST", "/password/login", "", map[string]string{"identifier": address, "password": authtest.Password})
			r.want(t, http.StatusOK, "")
			var out signInResult
			decode(t, r.body, &out)
			if out.Status != "verification_required" || out.Tokens != nil || out.Verification == nil {
				t.Fatalf("pending sign-up skipped proof: %s", r.body)
			}
			_, err = g.auth.User(t.Context(), iam.UserByUsername(name))
			if !errors.Is(err, iam.ErrUserNotFound) {
				t.Fatalf("pending sign-in created an account before proof: %v", err)
			}
			message := g.out.Last(t, iam.MessageVerification, address)
			r = g.confirmCode(t, "/verify/confirm", "", codeProof{message, out.Verification.Challenge})
			u, err := g.auth.User(t.Context(), iam.UserByUsername(name))
			noError(t, err)
			tokensFrom(t, r, u.ID)
			if i == 0 && !u.EmailVerified || i == 1 && !u.PhoneVerified {
				t.Fatal("confirmed registration remained unverified")
			}
		}
	})
	t.Run("AK-J03-C01_email_and_sms_require_delivered_proof", func(t *testing.T) {
		for i, address := range []string{"signup-person@example.com", "+12025550123"} {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				message := f.registered(t, address, fmt.Sprintf("provedperson%d", i))
				if message.Code == "" {
					t.Fatal("registration did not deliver a proof")
				}
				r := f.confirmCode(t, "/verify/confirm", "", message)
				r.want(t, http.StatusOK, "")
				var result signInResult
				decode(t, r.body, &result)
				if result.Status != "complete" || result.User == nil || result.Tokens == nil || result.User.TenantID != f.tenant {
					t.Fatalf("proof did not establish the intended directory account: %s", r.body)
				}
				if i == 0 && !result.User.EmailVerified || i == 1 && !result.User.PhoneVerified {
					t.Fatal("confirmed contact remained unverified")
				}
				f.call(t, "GET", "/me", result.Tokens.AccessToken, nil).want(t, http.StatusOK, "")
			})
		}
	})
	t.Run("AK-J03-C02_canonical_name_race_has_one_registration", func(t *testing.T) {
		names := []string{"racedperson", "RACEDPERSON"}
		results := make([]response, 2)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				results[i], errs[i] = f.request(t.Context(), "POST", "/register", "", map[string]string{"identifier": fmt.Sprintf("raced-person%d@example.com", i), "username": names[i], "password": authtest.Password})
			}()
		}
		close(start)
		wg.Wait()
		accepted, winner := 0, ""
		for i, r := range results {
			noError(t, errs[i])
			if r.status == http.StatusAccepted {
				accepted, winner = accepted+1, names[i]
				message := codeProof{f.out.Last(t, iam.MessageVerification, fmt.Sprintf("raced-person%d@example.com", i)), challengeOf(t, r)}
				f.confirmCode(t, "/verify/confirm", "", message).want(t, http.StatusOK, "")
			} else {
				r.want(t, http.StatusBadRequest, "username_in_use")
			}
		}
		if accepted != 1 {
			t.Fatalf("accepted %d competing canonical registrations", accepted)
		}
		// The winner keeps the spelling it registered.
		user, err := f.auth.User(t.Context(), iam.UserByUsername("racedperson"))
		noError(t, err)
		if user.Username != winner {
			t.Fatalf("canonical winner is %q, want %q", user.Username, winner)
		}
	})
	t.Run("AK-J03-C03_closed_and_invite_only_admission", func(t *testing.T) {
		for _, mode := range []iam.RegistrationMode{iam.RegistrationModeClosed, iam.RegistrationModeInviteOnly} {
			t.Run(string(mode), func(t *testing.T) {
				g := newFixture(t, authtest.WithConfig(func(c *authkit.Config) { c.Registration = mode }))
				r := g.register(t, "uninvited-person@example.com", "uninvitedperson")
				if mode == iam.RegistrationModeClosed {
					r.want(t, http.StatusNotFound, "")
				} else {
					r.want(t, http.StatusForbidden, "registration_disabled")
				}
				if len(g.out.Messages(iam.MessageVerification, "uninvited-person@example.com")) != 0 {
					t.Fatal("refused admission sent a signup proof")
				}
				_, err := g.auth.User(t.Context(), iam.UserByEmail("uninvited-person@example.com"))
				if !errors.Is(err, iam.ErrUserNotFound) {
					t.Fatalf("refused admission created an account: %v", err)
				}
			})
		}
	})
	t.Run("AK-J03-C04_verification_is_scoped_expiring_and_single_use", func(t *testing.T) {
		g := newFixture(t, multiTenant)
		const email = "scoped-proof@example.com"
		message := g.registered(t, email, "scopedproof")
		g.call(t, "POST", "/verify/confirm", "", map[string]string{"identifier": "wrong-person@example.com", "challenge": message.Challenge, "code": message.Code}).want(t, http.StatusUnauthorized, "invalid_code")
		id := iam.NewTenantID()
		noError(t, g.auth.CreateTenant(t.Context(), iam.Tenant{ID: id, Slug: "registration-other"}))
		view, err := g.auth.ForTenant(t.Context(), id)
		noError(t, err)
		server := httptest.NewServer(view.Handler())
		t.Cleanup(server.Close)
		other := &fixture{auth: view, server: server, t: t, dpop: f.dpop, cfg: f.cfg}
		other.confirmCode(t, "/verify/confirm", "", message).want(t, http.StatusUnauthorized, "invalid_code")
		g.confirmCode(t, "/verify/confirm", "", message).want(t, http.StatusOK, "")
		g.confirmCode(t, "/verify/confirm", "", message).want(t, http.StatusUnauthorized, "invalid_code")
		expired := g.registered(t, "expired-proof@example.com", "expiredproof")
		g.expireProofs(t)
		g.confirmCode(t, "/verify/confirm", "", expired).want(t, http.StatusUnauthorized, "invalid_code")
		_, err = g.auth.User(t.Context(), iam.UserByEmail(expired.To))
		if !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatal("expired proof created an account")
		}
	})
	t.Run("AK-J03-C05_abandon_requires_the_pending_password", func(t *testing.T) {
		const email = "abandoned-person@example.com"
		proof := f.registered(t, email, "abandonedperson")
		f.call(t, "POST", "/register/abandon", "", map[string]string{"identifier": email, "password": "wrong-secret"}).want(t, http.StatusNoContent, "")
		f.call(t, "POST", "/register/abandon", "", map[string]string{"identifier": email, "password": authtest.Password}).want(t, http.StatusNoContent, "")
		f.confirmCode(t, "/verify/confirm", "", proof).want(t, http.StatusUnauthorized, "invalid_code")
		fresh := f.registered(t, email, "abandonedperson")
		f.confirmCode(t, "/verify/confirm", "", fresh).want(t, http.StatusOK, "")
	})
	t.Run("AK-J03-C06_taken_contact_answers_like_a_fresh_one", func(t *testing.T) {
		owner := f.user(t)
		phoneOwner, err := f.auth.CreateUser(t.Context(), iam.NewUser{Phone: "+12025550188", Username: "takenphoneowner", Password: authtest.Password, PhoneVerified: true})
		noError(t, err)
		for i, address := range []string{owner.Email, *phoneOwner.Phone} {
			f.register(t, address, fmt.Sprintf("takenattempt%d", i)).want(t, http.StatusAccepted, "")
			if got := f.out.Messages(iam.MessageVerification, address); len(got) != 0 {
				t.Fatalf("taken %s received a sign-up code: %+v", address, got)
			}
			notice := f.out.Last(t, iam.MessageAccountExists, address)
			if notice.Token == "" {
				t.Fatalf("notice to %s carries no reset link", address)
			}
			f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": notice.Token, "new_password": fmt.Sprintf("Owner-reset-%d-password", i)}).want(t, http.StatusNoContent, "")
		}
		f.register(t, "fresh-beside-taken@example.com", "freshbesidetaken").want(t, http.StatusAccepted, "")
		f.out.Last(t, iam.MessageVerification, "fresh-beside-taken@example.com")

		// A username held by a pending sign-up is refused whether or not the
		// email is taken, so the refusal says nothing about the email.
		other := f.user(t)
		f.register(t, "holds-a-name@example.com", "pendingname").want(t, http.StatusAccepted, "")
		f.register(t, "free-address@example.com", "pendingname").want(t, http.StatusBadRequest, "username_in_use")
		f.register(t, other.Email, "pendingname").want(t, http.StatusBadRequest, "username_in_use")

		// Every follow-up to a sign-up looks the same for a free and a taken
		// address, and a second sign-up never reaches a pending one's code.
		const attempt = "Attempt-password-42"
		holder := f.user(t)
		free := fmt.Sprintf("never-registered-%d@example.com", time.Now().UnixNano())
		for i, address := range []string{free, holder.Email} {
			name := fmt.Sprintf("probename%d", i)
			signUp := func(username string) response {
				return f.call(t, "POST", "/register", "", map[string]string{"identifier": address, "username": username, "password": attempt})
			}
			held := func() bool {
				var a struct {
					Username struct {
						Available bool `json:"available"`
					} `json:"username"`
				}
				decode(t, f.call(t, "GET", "/register/availability?username="+name, "", nil).body, &a)
				return !a.Username.Available
			}
			signUp(name).want(t, http.StatusAccepted, "")
			if !held() {
				t.Fatalf("sign-up %d left its username free", i)
			}
			signUp(name+"x").want(t, http.StatusBadRequest, "email_in_use")
			r := f.call(t, "POST", "/password/login", "", map[string]string{"identifier": address, "password": attempt})
			r.want(t, http.StatusOK, "")
			var login signInResult
			decode(t, r.body, &login)
			if login.Status != "verification_required" || login.Tokens != nil {
				t.Fatalf("sign-up %d password answered %s", i, r.body)
			}
			for range 6 {
				f.call(t, "POST", "/password/login", "", map[string]string{"identifier": address, "password": attempt}).want(t, http.StatusOK, "")
			}
			sent := iam.MessageVerification
			if i == 1 {
				sent = iam.MessageAccountExists
			}
			// The sign-up's message plus six re-sends; the seventh sign-in sends nothing.
			if got := len(f.out.Messages(sent, address)); got != 7 {
				t.Fatalf("sign-up %d sent %d messages to its address, want 7", i, got)
			}
			f.call(t, "POST", "/register/abandon", "", map[string]string{"identifier": address, "password": attempt}).want(t, http.StatusNoContent, "")
			if held() {
				t.Fatalf("abandoned sign-up %d kept its username", i)
			}
		}
		f.signIn(t, holder)

		session := f.signIn(t, other)
		f.call(t, "PUT", "/me/email", session.AccessToken, map[string]string{"email": owner.Email}).want(t, http.StatusAccepted, "")
		if got := f.out.Messages(iam.MessageAccountExists, owner.Email); len(got) != 2 {
			t.Fatalf("email change onto a taken address sent %d notices to its owner, want 2", len(got))
		}

		r := f.call(t, "GET", "/register/availability?username=freename7&email="+url.QueryEscape(owner.Email)+"&phone_number="+url.QueryEscape(*phoneOwner.Phone), "", nil)
		r.want(t, http.StatusOK, "")
		var answered map[string]json.RawMessage
		decode(t, r.body, &answered)
		if answered["username"] == nil || string(answered["email"]) != "null" || string(answered["phone_number"]) != "null" {
			t.Fatalf("availability answered beyond the username: %s", r.body)
		}
		f.call(t, "GET", "/register/availability?email="+url.QueryEscape(owner.Email), "", nil).want(t, http.StatusBadRequest, "invalid_request")

		g := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) { d.Email = refuseAccountExists{d.Email} }))
		u := g.user(t)
		g.register(t, u.Email, "fallbackattempt").want(t, http.StatusAccepted, "")
		if g.out.Last(t, iam.MessagePasswordReset, u.Email).Token == "" {
			t.Fatal("a sender without account_exists copy got no reset link")
		}
	})
	t.Run("AK-J03-C07_common_password_is_refused_whatever_its_case_and_separators", func(t *testing.T) {
		signUp := func(i int, password string) response {
			return f.call(t, "POST", "/register", "", map[string]string{"identifier": fmt.Sprintf("common-attempt-%d@example.com", i), "username": fmt.Sprintf("commonattempt%d", i), "password": password})
		}
		for i, password := range []string{"changeme", "change-me", "Change.Me", "CHANGE ME", "Pass_Word-1"} {
			signUp(i, password).want(t, http.StatusBadRequest, "password_too_common")
		}
		signUp(9, "Tr4il-Mix-Quokka").want(t, http.StatusAccepted, "")
		u := f.user(t)
		session := f.signIn(t, u)
		f.call(t, "PUT", "/me/password", session.AccessToken, map[string]string{"new_password": "Change-Me"}).want(t, http.StatusBadRequest, "password_too_common")
	})
	t.Run("AK-J03-C09_a_pending_sign_up_holds_its_name_until_confirmed_or_lapsed", func(t *testing.T) {
		gate := &nameCheckGate{key: naming.Key("HeldName"), both: make(chan struct{})}
		g := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) { d.Postgres = tracedPool(t, gate) }))
		clock := testclock.Wall()
		testclock.Use(g.auth, clock.Now)
		// Both sign-ups pass the name check before either is stored.
		names := []string{"HeldName", "HELDNAME"}
		addresses := []string{"held-name-0@example.com", "held-name-1@example.com"}
		results := make([]response, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() {
				results[i], errs[i] = g.request(t.Context(), "POST", "/register", "", map[string]string{"identifier": addresses[i], "username": names[i], "password": authtest.Password})
			})
		}
		wg.Wait()
		if n := gate.checks(); n != 2 {
			t.Fatalf("%d sign-ups ran the name check, want both before either was stored", n)
		}
		winner := -1
		for i, r := range results {
			noError(t, errs[i])
			if r.status != http.StatusAccepted {
				r.want(t, http.StatusBadRequest, "username_in_use")
				continue
			}
			if winner >= 0 {
				t.Fatal("two concurrent sign-ups for one name were both accepted")
			}
			winner = i
		}
		if winner < 0 {
			t.Fatal("neither concurrent sign-up was accepted")
		}
		// Held against every other claim until it is confirmed.
		g.register(t, "held-name-2@example.com", "heldnarne").want(t, http.StatusBadRequest, "username_in_use")
		if _, err := g.auth.CreateUser(t.Context(), iam.NewUser{Username: "HeldName"}); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a new account took a pending sign-up's name: %v", err)
		}
		proof := codeProof{g.out.Last(t, iam.MessageVerification, addresses[winner]), challengeOf(t, results[winner])}
		g.confirmCode(t, "/verify/confirm", "", proof).want(t, http.StatusOK, "")
		u, err := g.auth.User(t.Context(), iam.UserByUsername("heldname"))
		noError(t, err)
		if u.Username != names[winner] || u.Email == nil || *u.Email != addresses[winner] {
			t.Fatalf("the confirmed sign-up is %q (%v), want %q at %s", u.Username, u.Email, names[winner], addresses[winner])
		}
		// A hold lapses with its sign-up, and the name is free again.
		lapsed := g.registered(t, "lapsing-name@example.com", "LapsingName")
		if err := g.auth.CheckUsername(t.Context(), "LapsingName"); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a pending sign-up's name is available: %v", err)
		}
		clock.Advance(time.Hour + time.Minute)
		g.expireProofs(t)
		noError(t, g.auth.CheckUsername(t.Context(), "LapsingName"))
		fresh := g.registered(t, "lapsed-name@example.com", "lapsingname")
		g.confirmCode(t, "/verify/confirm", "", lapsed).want(t, http.StatusUnauthorized, "invalid_code")
		g.confirmCode(t, "/verify/confirm", "", fresh).want(t, http.StatusOK, "")
	})
}

// nameCheckGate holds each sign-up's name check for key until two have run
// it, so both pass the check before either stores its sign-up.
type nameCheckGate struct {
	key  string
	mu   sync.Mutex
	seen int
	both chan struct{}
}

type nameCheckQuery struct{}

func (g *nameCheckGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "-- name: UserEmailOrUsernameTaken ") && slices.Contains(data.Args, any(g.key)) {
		return context.WithValue(ctx, nameCheckQuery{}, true)
	}
	return ctx
}

func (g *nameCheckGate) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(nameCheckQuery{}) == nil {
		return
	}
	g.mu.Lock()
	if g.seen++; g.seen == 2 {
		close(g.both)
	}
	g.mu.Unlock()
	select {
	case <-g.both:
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
}

func (g *nameCheckGate) checks() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seen
}

func TestCriticalRegistrationLockout(t *testing.T) {
	t.Parallel()
	t.Run("AK-J03-C08_one_address_cannot_lock_a_pending_sign_up_out_of_its_code", func(t *testing.T) {
		defaults := httpapi.DefaultRateLimits()
		request, confirm := defaults["verify_request"], defaults["verify_confirm"]
		// No cooldown, so one address spends its whole resend budget now.
		request.Cooldown = 0
		f := newFixture(t, behindProxy(map[string]config.RateLimit{
			"verify_request": request, "verify_confirm": confirm,
			"verify_request_identifier":  defaults["verify_request_identifier"],
			"register_create_identifier": defaults["register_create_identifier"],
		}))
		const email = "locked-out-signup@example.com"
		const attacker, owner = "192.0.2.30", "198.51.100.40"
		own := challengeOf(t, f.from(t, owner, "/register", map[string]string{"identifier": email, "username": "lockedoutsignup", "password": authtest.Password}))
		code := f.out.Last(t, iam.MessageVerification, email).Code
		// Every resend one address may ask for, then wrong codes naming the
		// address, five per challenge, until its confirm budget is spent.
		var spent []string
		for range request.Limit {
			spent = append(spent, challengeOf(t, f.from(t, attacker, "/verify/request", map[string]string{"identifier": email})))
		}
		f.from(t, attacker, "/verify/request", map[string]string{"identifier": email}).want(t, http.StatusTooManyRequests, "rate_limited")
		wrong := f.wrongCode(t, email)
		for i := range confirm.Limit {
			f.from(t, attacker, "/verify/confirm", map[string]string{"identifier": email, "challenge": spent[i/maxFailures], "code": wrong}).want(t, http.StatusUnauthorized, "invalid_code")
		}
		f.from(t, attacker, "/verify/confirm", map[string]string{"challenge": spent[0], "code": wrong}).want(t, http.StatusTooManyRequests, "rate_limited")
		// The owner's code for its own sign-up still makes the account.
		r := f.from(t, owner, "/verify/confirm", map[string]string{"challenge": own, "code": code})
		u, err := f.auth.User(t.Context(), iam.UserByEmail(email))
		noError(t, err)
		tokensFrom(t, r, u.ID)
	})
}

// refuseAccountExists is a host sender with no copy for account_exists.
type refuseAccountExists struct{ authkit.EmailSender }

func (r refuseAccountExists) Send(ctx context.Context, m iam.EmailMessage) error {
	if m.Kind == iam.MessageAccountExists {
		return errors.New("no copy for account_exists")
	}
	return r.EmailSender.Send(ctx, m)
}

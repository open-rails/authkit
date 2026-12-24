package critical_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
)

// A username is stored and shown as typed; every comparison uses its key
// (naming.Key): case-folded, and lookalikes (I l 1, O 0, m rn) folded too.
func TestCriticalUsernameSpelling(t *testing.T) {
	t.Parallel()
	// suffix makes a fixture's names unique; hex has no letter the key folds.
	suffix := func(t *testing.T) string {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	create := func(t *testing.T, f *fixture, name string) iam.User {
		t.Helper()
		u, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: strings.ToLower(name) + "@example.com", Username: name, Password: authtest.Password, EmailVerified: true})
		noError(t, err)
		return u
	}
	taken := func(t *testing.T, f *fixture, name string) {
		t.Helper()
		if err := f.auth.Users().CheckUsername(t.Context(), name); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("CheckUsername(%q) = %v, want ErrUsernameInUse", name, err)
		}
		if _, err := f.auth.Users().Create(t.Context(), iam.NewUser{Username: name}); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a new account took %q: %v", name, err)
		}
	}
	resolves := func(t *testing.T, f *fixture, name, id, spelled string, alias bool) {
		t.Helper()
		got, err := f.auth.Users().ResolveUsername(t.Context(), name)
		noError(t, err)
		if got.ID != id || got.CanonicalName != spelled || got.IsAlias != alias {
			t.Fatalf("ResolveUsername(%q) = %+v, want %s %q alias=%v", name, got, id, spelled, alias)
		}
	}
	type profile struct {
		Username string `json:"username"`
		Naming   struct {
			Aliases []struct {
				Name string `json:"name"`
			} `json:"aliases"`
			Allowed      bool       `json:"allowed"`
			NextRenameAt *time.Time `json:"next_rename_at"`
		} `json:"naming"`
	}

	t.Run("AK-J51-C01_a_username_is_stored_and_shown_as_typed", func(t *testing.T) {
		f := newFixture(t)
		name := "DarkAngel_" + suffix(t)
		u := create(t, f, name)
		shows := func(where, got string) {
			t.Helper()
			if got != name {
				t.Fatalf("%s shows %q, want %q", where, got, name)
			}
		}
		shows("CreateUser", u.Username)
		byName, err := f.auth.Users().Get(t.Context(), iam.UserByUsername(strings.ToLower(name)))
		noError(t, err)
		if byName.ID != u.ID {
			t.Fatalf("User by the lowercase name found %s, want %s", byName.ID, u.ID)
		}
		shows("User", byName.Username)
		public, err := f.auth.Users().Public(t.Context(), []string{u.ID})
		noError(t, err)
		shows("PublicUsers", public[u.ID].Username)
		shows("DisplayName", public[u.ID].DisplayName())
		resolves(t, f, strings.ToUpper(name), u.ID, name, false)
		info, err := f.auth.UserInfo().Get(t.Context(), []string{u.ID})
		noError(t, err)
		shows("UserInfo", info[u.ID].Username)
		shows("UserInfo name", info[u.ID].Name)
		r := f.call(t, "GET", "/users?username="+url.QueryEscape(strings.ToLower(name)), "", nil)
		r.want(t, http.StatusOK, "")
		var page struct {
			Data []iam.PublicUser `json:"data"`
		}
		decode(t, r.body, &page)
		if len(page.Data) != 1 || page.Data[0].ID != u.ID {
			t.Fatalf("GET /users?username= answered %s", r.body)
		}
		shows("GET /users", page.Data[0].Username)
		var me profile
		decode(t, f.call(t, "GET", "/me", f.signIn(t, authtest.User{User: u, Email: *u.Email, Password: authtest.Password}).AccessToken, nil).body, &me)
		shows("GET /me", me.Username)
	})

	t.Run("AK-J51-C03_a_name_in_another_case_or_lookalike_is_taken_and_resolves_to_its_owner", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		s := suffix(t)
		name := "Moonlight_" + s
		holder := create(t, f, name)
		lookalikes := []string{strings.ToLower(name), strings.ToUpper(name), "MoonIight_" + s, "moon1ight_" + s, "rnoonlight_" + s, "M00NLIGHT_" + s, "moonllght_" + s}
		for _, other := range lookalikes {
			taken(t, f, other)
			resolves(t, f, other, holder.ID, name, false)
			var a struct {
				Available bool    `json:"available"`
				Error     *string `json:"error"`
			}
			r := f.call(t, "GET", "/usernames/availability?username="+url.QueryEscape(other), "", nil)
			r.want(t, http.StatusOK, "")
			decode(t, r.body, &a)
			if a.Available || a.Error == nil || *a.Error != "username_in_use" {
				t.Fatalf("%q beside %q answered %s", other, name, r.body)
			}
		}
		// The user directory's search compares keys too.
		page, err := f.auth.Users().List(t.Context(), iam.UserQuery{Search: "M00NL1GHT"})
		noError(t, err)
		if !slices.ContainsFunc(page.Items, func(e iam.UserEntry) bool { return e.User.ID == holder.ID }) {
			t.Fatalf("ListUsers search for a lookalike missed %q", name)
		}
		// A former name's reservation holds its lookalikes.
		renamed := "Sunrise_" + s
		_, err = f.auth.Users().Update(t.Context(), iam.SystemIdentity(), holder.ID, iam.UserUpdate{Username: &renamed})
		noError(t, err)
		taken(t, f, "MOONL1GHT_"+s)
		resolves(t, f, "rnoonlight_"+s, holder.ID, renamed, true)
		// So does a purged account's.
		gone := create(t, f, "Starlight_"+s)
		rows, err := f.auth.Users().Purge(t.Context(), []string{gone.ID})
		goodBatch(t, rows, err)
		f.purged(t, gone.ID)
		taken(t, f, "StarIight_"+s)
		// And a pending sign-up's.
		f.register(t, "pending-a-"+s+"@example.com", "PendingName_"+s).want(t, http.StatusAccepted, "")
		f.register(t, "pending-b-"+s+"@example.com", "pendingnarne_"+s).want(t, http.StatusBadRequest, "username_in_use")
	})

	t.Run("AK-J51-C04_a_change_of_case_or_lookalike_is_a_respelling_without_a_reservation_or_cooldown", func(t *testing.T) {
		f := newFixture(t)
		s := suffix(t)
		u := create(t, f, "milo_"+s)
		token := f.signIn(t, authtest.User{User: u, Email: *u.Email, Password: authtest.Password}).AccessToken
		patch := func(name string) profile {
			t.Helper()
			r := f.call(t, "PATCH", "/me", token, map[string]string{"username": name})
			r.want(t, http.StatusOK, "")
			var p profile
			decode(t, r.body, &p)
			if p.Username != name {
				t.Fatalf("after renaming to %q the profile shows %q", name, p.Username)
			}
			return p
		}
		for _, spelling := range []string{"Milo_" + strings.ToUpper(s), "MIL0_" + s, "milo_" + s} {
			p := patch(spelling)
			if len(p.Naming.Aliases) != 0 || !p.Naming.Allowed || p.Naming.NextRenameAt != nil {
				t.Fatalf("respelling to %q reserved a name or started the cooldown: %+v", spelling, p.Naming)
			}
			resolves(t, f, "MILO_"+s, u.ID, spelling, false)
		}
		// The cooldown never started: a real rename goes through, its former
		// name keeps the spelling it had, and only now does the cooldown apply.
		patch("Mil0_" + s)
		p := patch("Nova_" + s)
		if len(p.Naming.Aliases) != 1 || p.Naming.Aliases[0].Name != "Mil0_"+s || p.Naming.Allowed {
			t.Fatalf("a rename after respellings left %+v", p.Naming)
		}
		f.call(t, "PATCH", "/me", token, map[string]string{"username": "Vega_" + s}).want(t, http.StatusTooManyRequests, "rename_rate_limited")
	})

	t.Run("AK-J51-C05_sign_in_by_username_ignores_case_and_lookalikes", func(t *testing.T) {
		f := newFixture(t)
		s := suffix(t)
		name := "DarkAngel_" + s
		u := create(t, f, name)
		login := func(identifier, password string) response {
			return f.call(t, "POST", "/password/login", "", map[string]string{"identifier": identifier, "password": password})
		}
		for _, identifier := range []string{strings.ToLower(name), strings.ToUpper(name), "darkangeI_" + s, "DARKANGE1_" + s} {
			r := login(identifier, authtest.Password)
			r.want(t, http.StatusOK, "")
			var result signInResult
			decode(t, r.body, &result)
			if result.Status != "complete" || result.User == nil || result.User.ID != u.ID || result.User.Username != name {
				t.Fatalf("sign-in as %q answered %s", identifier, r.body)
			}
		}
		for _, identifier := range []string{"darkangel_" + s, "DarkAngeI_" + s, "darkange1_" + s, "DARKANGEL_" + s} {
			login(identifier, "wrong-password").want(t, http.StatusUnauthorized, "invalid_credentials")
		}
	})

	t.Run("AK-J51-C08_a_respelling_reaches_a_provisioning_target", func(t *testing.T) {
		target := newSCIMTarget()
		f := newFixture(t, withTarget(target)...)
		f.startFleet(t)
		f.synced(t)
		s := suffix(t)
		u := create(t, f, "milo_"+s)
		pushed := func(want string) bool {
			target.mu.Lock()
			defer target.mu.Unlock()
			for _, have := range target.users {
				if have.ExternalID == u.ID {
					return have.UserName == want
				}
			}
			return false
		}
		eventually(t, "the target receiving the account", func() bool { return pushed("milo_" + s) })
		respelled := "Milo_" + strings.ToUpper(s)
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Username: &respelled})
		noError(t, err)
		eventually(t, "the target receiving the respelling", func() bool { return pushed(respelled) })
	})
	t.Run("AK-J51-C09_an_import_holds_only_its_tenants_names", func(t *testing.T) {
		gate := &importGate{held: make(chan struct{}), release: make(chan struct{})}
		f := newFixture(t, multiTenant, authtest.WithDeps(func(d *authkit.Deps) { d.Postgres = tracedPool(t, gate) }))
		release := sync.OnceFunc(func() { close(gate.release) })
		t.Cleanup(release)
		s := suffix(t)
		id := iam.NewTenantID()
		noError(t, f.auth.Tenants().Create(t.Context(), iam.Tenant{ID: id, Slug: "names-" + s}))
		view, err := f.auth.ForTenant(t.Context(), id)
		noError(t, err)
		server := httptest.NewServer(view.Handler())
		t.Cleanup(server.Close)
		other := &fixture{auth: f.auth, server: server, t: t, dpop: f.dpop, cfg: f.cfg}

		// A full chunk, held once it has locked its tenant's names.
		rows := make([]iam.ImportUser, 1000)
		for i := range rows {
			rows[i] = iam.ImportUser{Username: fmt.Sprintf("bulk%04d_%s", i, s)}
		}
		var imported iam.ImportResult
		importDone := make(chan error, 1)
		go func() {
			var err error
			imported, err = f.auth.Imports().Users(t.Context(), rows, iam.ImportOptions{})
			importDone <- err
		}()
		select {
		case <-gate.held:
		case err := <-importDone:
			t.Fatalf("the import finished without holding its names: %v", err)
		case <-time.After(30 * time.Second):
			t.Fatal("the import never locked its names")
		}
		// Another tenant's sign-ups go through meanwhile.
		for i := range 3 {
			address := fmt.Sprintf("elsewhere-%d-%s@example.com", i, s)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			r, err := other.request(ctx, "POST", "/register", "", map[string]string{"identifier": address, "username": fmt.Sprintf("elsewhere%d_%s", i, s), "password": authtest.Password})
			if err == nil {
				proof := codeProof{f.out.Last(t, iam.MessageVerification, address), challengeOf(t, r)}
				r, err = other.request(ctx, "POST", "/verify/confirm", "", map[string]string{"challenge": proof.Challenge, "code": proof.Code})
			}
			cancel()
			if err != nil {
				t.Fatalf("a sign-up in another tenant waited for the import: %v", err)
			}
			r.want(t, http.StatusOK, "")
		}
		// A claim in the importing tenant waits for the chunk, and only for it.
		claimed := make(chan error, 1)
		go func() {
			_, err := f.auth.Users().Create(t.Context(), iam.NewUser{Username: "unrelated_" + s})
			claimed <- err
		}()
		select {
		case err := <-claimed:
			t.Fatalf("a claim in the importing tenant ran inside its chunk: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		release()
		select {
		case err := <-importDone:
			noError(t, err)
			if imported.Inserted != len(rows) {
				t.Fatalf("the import inserted %d of %d rows", imported.Inserted, len(rows))
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the import did not finish")
		}
		select {
		case err := <-claimed:
			noError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("the claim waited past the import's chunk")
		}
	})
}

// importGate holds the first import chunk once it has locked its tenant's
// names (the next statement drops expired aliases) until released.
type importGate struct {
	once    sync.Once
	held    chan struct{}
	release chan struct{}
}

func (g *importGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(data.SQL, "-- name: ImportReleaseAliases ") {
		return ctx
	}
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.held)
		select {
		case <-g.release:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (*importGate) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

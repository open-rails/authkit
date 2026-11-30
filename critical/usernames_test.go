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
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	internalmigrations "github.com/open-rails/authkit/internal/migrations/postgres"
	"github.com/open-rails/authkit/naming"
	"github.com/open-rails/migratekit"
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
		u, err := f.auth.CreateUser(t.Context(), iam.NewUser{Email: strings.ToLower(name) + "@example.com", Username: name, Password: authtest.Password, EmailVerified: true})
		noError(t, err)
		return u
	}
	taken := func(t *testing.T, f *fixture, name string) {
		t.Helper()
		if err := f.auth.CheckUsername(t.Context(), name); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("CheckUsername(%q) = %v, want ErrUsernameInUse", name, err)
		}
		if _, err := f.auth.CreateUser(t.Context(), iam.NewUser{Username: name}); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a new account took %q: %v", name, err)
		}
	}
	resolves := func(t *testing.T, f *fixture, name, id, spelled string, alias bool) {
		t.Helper()
		got, err := f.auth.ResolveUsername(t.Context(), name)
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
		byName, err := f.auth.User(t.Context(), iam.UserByUsername(strings.ToLower(name)))
		noError(t, err)
		if byName.ID != u.ID {
			t.Fatalf("User by the lowercase name found %s, want %s", byName.ID, u.ID)
		}
		shows("User", byName.Username)
		public, err := f.auth.PublicUsers(t.Context(), []string{u.ID})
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

	t.Run("AK-J51-C02_a_name_differing_only_in_case_is_taken", func(t *testing.T) {
		f := newFixture(t)
		s := suffix(t)
		name := "DarkAngel_" + s
		holder := create(t, f, name)
		for _, other := range []string{strings.ToLower(name), strings.ToUpper(name), "dARKaNGEL_" + strings.ToUpper(s)} {
			taken(t, f, other)
			var a struct {
				Username struct {
					Available bool `json:"available"`
				} `json:"username"`
			}
			r := f.call(t, "GET", "/usernames/availability?username="+url.QueryEscape(other), "", nil)
			r.want(t, http.StatusOK, "")
			decode(t, r.body, &a)
			if a.Username.Available {
				t.Fatalf("%q is available beside %q: %s", other, name, r.body)
			}
		}
		kept, err := f.auth.User(t.Context(), iam.UserByID(holder.ID))
		noError(t, err)
		if kept.Username != name {
			t.Fatalf("the holder shows %q, want %q", kept.Username, name)
		}
	})

	t.Run("AK-J51-C03_a_lookalike_name_is_taken_and_resolves_to_its_owner", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		s := suffix(t)
		name := "Moonlight_" + s
		holder := create(t, f, name)
		lookalikes := []string{"MoonIight_" + s, "moon1ight_" + s, "rnoonlight_" + s, "M00NLIGHT_" + s, "moonllght_" + s}
		for _, other := range lookalikes {
			taken(t, f, other)
			resolves(t, f, other, holder.ID, name, false)
		}
		// The user directory's search compares keys too.
		page, err := f.auth.ListUsers(t.Context(), iam.UserQuery{Search: "M00NL1GHT"})
		noError(t, err)
		if !slices.ContainsFunc(page.Items, func(e iam.UserEntry) bool { return e.User.ID == holder.ID }) {
			t.Fatalf("ListUsers search for a lookalike missed %q", name)
		}
		// A former name's reservation holds its lookalikes.
		renamed := "Sunrise_" + s
		_, err = f.auth.UpdateUser(t.Context(), iam.SystemIdentity(), holder.ID, iam.UserUpdate{Username: &renamed})
		noError(t, err)
		taken(t, f, "MOONL1GHT_"+s)
		resolves(t, f, "rnoonlight_"+s, holder.ID, renamed, true)
		// So does a purged account's.
		gone := create(t, f, "Starlight_"+s)
		rows, err := f.auth.PurgeUsers(t.Context(), []string{gone.ID})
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

	t.Run("AK-J51-C05_sign_in_by_username_ignores_case_and_lookalikes_which_share_one_budget", func(t *testing.T) {
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			config.Tune(c, func(tn *config.Tuning) {
				tn.RateLimits["password_login_identifier"] = config.RateLimit{Limit: 4, Window: time.Hour}
			})
		}))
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
		login("dArKaNgEl_"+s, "wrong-password").want(t, http.StatusTooManyRequests, "rate_limited")
	})

	t.Run("AK-J51-C06_import_keeps_the_hosts_spelling_and_matches_its_key", func(t *testing.T) {
		f := newFixture(t)
		s := suffix(t)
		name := "Legacy_DarkAngel_" + s
		res, err := f.auth.ImportUsers(t.Context(), []iam.ImportUser{{Username: name}, {Username: "legacy_darkangeI_" + s}}, iam.ImportOptions{})
		noError(t, err)
		first, dup := res.Rows[0], res.Rows[1]
		if first.Status != iam.ImportInserted || dup.Status != iam.ImportSkipped || dup.Reason != iam.ImportDuplicateInBatch || dup.MatchedBy != iam.ImportMatchUsername || dup.UserID != first.UserID {
			t.Fatalf("a lookalike in one batch imported as %+v", res.Rows)
		}
		u, err := f.auth.User(t.Context(), iam.UserByID(first.UserID))
		noError(t, err)
		if u.Username != name {
			t.Fatalf("import stored %q, want %q", u.Username, name)
		}
		resolves(t, f, strings.ToLower(name), first.UserID, name, false)
		again, err := f.auth.ImportUsers(t.Context(), []iam.ImportUser{{Username: "LEGACY_DARKANGE1_" + s}}, iam.ImportOptions{})
		noError(t, err)
		if row := again.Rows[0]; row.Status != iam.ImportSkipped || row.Reason != iam.ImportAlreadyExists || row.MatchedBy != iam.ImportMatchUsername || row.UserID != first.UserID {
			t.Fatalf("a lookalike of an imported name imported as %+v", row)
		}
	})

	t.Run("AK-J51-C07_existing_names_are_rekeyed_and_two_accounts_sharing_a_key_refuse_the_migration", func(t *testing.T) {
		pool, err := pgxpool.New(t.Context(), os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
		noError(t, err)
		t.Cleanup(pool.Close)
		// legacy builds a schema migrated to just before the key, holding
		// accounts and claims the old build wrote.
		legacy := func(t *testing.T, users map[string]string, aliases map[string]*time.Time) (string, iam.TenantID) {
			t.Helper()
			schema := "critical_" + strings.ReplaceAll(iam.NewTenantID().String(), "-", "")
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
					t.Error(err)
				}
			})
			all, err := migratekit.LoadFromFS(internalmigrations.FS)
			noError(t, err)
			before := slices.IndexFunc(all, func(m migratekit.Migration) bool { return strings.Contains(m.Name, "username_key") })
			if before < 0 {
				t.Fatal("no username_key migration")
			}
			m, err := migratekit.NewPostgresFromPGXPool(pool, "authkit")
			noError(t, err)
			defer m.Close()
			noError(t, m.WithSchema(schema).WithImmutableMigrations().ApplyMigrations(t.Context(), all[:before]))
			tenant := iam.NewTenantID()
			q := func(sql string, args ...any) {
				t.Helper()
				_, err := pool.Exec(t.Context(), strings.ReplaceAll(sql, "S.", pgx.Identifier{schema}.Sanitize()+"."), args...)
				noError(t, err)
			}
			// The tenant as CreateTenant makes it: its row and canonical group.
			q("INSERT INTO S.tenants (id, slug) VALUES ($1, $2)", tenant.String(), "legacy-"+tenant.String()[:8])
			q("INSERT INTO S.permission_groups (id, persona, tenant_id) VALUES ($1, 'tenant', $1)", tenant.String())
			for id, name := range users {
				q("INSERT INTO S.users (id, tenant_id, username) VALUES ($1, $2, $3)", id, tenant.String(), name)
			}
			for name, expires := range aliases {
				q("INSERT INTO S.name_claims (tenant_id, name, owner_id, canonical, expires_at) VALUES ($1, $2, $3, false, $4)", tenant.String(), name, iam.NewTenantID().String(), expires)
			}
			return schema, tenant
		}
		later := time.Now().Add(30 * 24 * time.Hour)
		dark, moon := iam.NewTenantID().String(), iam.NewTenantID().String()
		schema, tenant := legacy(t, map[string]string{dark: "DarkAngel", moon: "moonlight"},
			map[string]*time.Time{"rnoonlight": nil, "starlight": &later, "stariight": nil})
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Database = authkit.DatabaseConfig{Schema: schema, RiverSchema: schema}
			c.DefaultTenantID = tenant
		}))
		// Existing names keep resolving, by any spelling of their key.
		resolves(t, f, "darkangeI", dark, "DarkAngel", false)
		resolves(t, f, "MOONLIGHT", moon, "moonlight", false)
		resolves(t, f, "moonlight", moon, "moonlight", false)
		// A colliding reservation folded into the claim that keeps the key.
		taken(t, f, "rnoonlight")
		taken(t, f, "StarIight")

		// Two accounts whose names now share a key: nothing is renamed.
		clash, _ := legacy(t, map[string]string{iam.NewTenantID().String(): "gamer1", iam.NewTenantID().String(): "gamerl"}, nil)
		err = authkit.Migrate(t.Context(), pool, authkit.DatabaseConfig{Schema: clash, RiverSchema: clash})
		if err == nil || !strings.Contains(err.Error(), "gamer1") || !strings.Contains(err.Error(), "gamerl") {
			t.Fatalf("Migrate of two accounts sharing a key = %v, want a refusal naming both", err)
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
		_, err := f.auth.UpdateUser(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Username: &respelled})
		noError(t, err)
		eventually(t, "the target receiving the respelling", func() bool { return pushed(respelled) })
	})
	t.Run("AK-J51-C09_an_import_holds_only_its_tenants_names_and_a_claim_only_its_own", func(t *testing.T) {
		gate := &importGate{held: make(chan struct{}), release: make(chan struct{})}
		f := newFixture(t, multiTenant, authtest.WithDeps(func(d *authkit.Deps) { d.Postgres = tracedPool(t, gate) }))
		release := sync.OnceFunc(func() { close(gate.release) })
		t.Cleanup(release)
		s := suffix(t)
		id := iam.NewTenantID()
		noError(t, f.auth.CreateTenant(t.Context(), iam.Tenant{ID: id, Slug: "names-" + s}))
		view, err := f.auth.ForTenant(t.Context(), id)
		noError(t, err)
		server := httptest.NewServer(view.Handler())
		t.Cleanup(server.Close)
		other := &fixture{auth: view, server: server, t: t, dpop: f.dpop, cfg: f.cfg}

		// A full chunk, held once it has locked its tenant's names.
		rows := make([]iam.ImportUser, 1000)
		for i := range rows {
			rows[i] = iam.ImportUser{Username: fmt.Sprintf("bulk%04d_%s", i, s)}
		}
		var imported iam.ImportResult
		importDone := make(chan error, 1)
		go func() {
			var err error
			imported, err = f.auth.ImportUsers(t.Context(), rows, iam.ImportOptions{})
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
			_, err := f.auth.CreateUser(t.Context(), iam.NewUser{Username: "unrelated_" + s})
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

		// Claims of different names never wait on each other: one held open in
		// a host transaction leaves another free, even one the striped lock
		// this replaced would have serialized with it.
		holder := "holder_" + s
		mate := stripeMate(t, f, holder, s)
		tx, err := f.pool.Begin(t.Context())
		noError(t, err)
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, err = f.auth.CreateUser(t.Context(), iam.NewUser{Username: holder}, authkit.InTx(tx))
		noError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if _, err := f.auth.CreateUser(ctx, iam.NewUser{Username: mate}); err != nil {
			t.Fatalf("a claim of %q waited for one of %q: %v", mate, holder, err)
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

// stripeMate is a name, suffixed s, whose claim the lock this replaced (one
// of 256 stripes per tenant and key) serialized with name's.
func stripeMate(t *testing.T, f *fixture, name, s string) string {
	t.Helper()
	byKey := map[string]string{}
	keys := make([]string, 0, 4096)
	for i := range 4096 {
		n := fmt.Sprintf("peer%04d_%s", i, s)
		byKey[naming.Key(n)] = n
		keys = append(keys, naming.Key(n))
	}
	var key string
	err := f.pool.QueryRow(t.Context(), `SELECT k FROM unnest($3::text[]) AS k
WHERE hashtextextended($1::text || ':user::' || k, 631335) & 255 = hashtextextended($1::text || ':user::' || $2::text, 631335) & 255
LIMIT 1`, f.tenant.String(), naming.Key(name), keys).Scan(&key)
	noError(t, err)
	return byKey[key]
}

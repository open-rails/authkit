package critical_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	internalmigrations "github.com/open-rails/authkit/internal/migrations/postgres"
	"github.com/open-rails/authkit/internal/testclock"
	"github.com/open-rails/authkit/naming"
	"github.com/open-rails/migratekit"
)

// A deleted account's name stays reserved until naming.DeletedNameReservation
// (90 days) after its deletion: held by the account through the recovery
// window, then resolving to no one after the purge. Its former names keep
// their own expiry.
func TestCriticalDeletedNames(t *testing.T) {
	t.Parallel()
	// purge deletes u for good through the real purge worker.
	purge := func(t *testing.T, f *fixture, u authtest.User) {
		t.Helper()
		rows, err := f.auth.Users().Purge(t.Context(), []string{u.ID})
		goodBatch(t, rows, err)
		f.purged(t, u.ID)
	}
	taken := func(t *testing.T, f *fixture, name string) {
		t.Helper()
		if err := f.auth.Users().CheckUsername(t.Context(), name); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("CheckUsername(%q) = %v, want ErrUsernameInUse", name, err)
		}
		if _, err := f.auth.Users().Create(t.Context(), iam.NewUser{Username: name}); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a new account took reserved %q: %v", name, err)
		}
		if got, err := f.auth.Users().ResolveUsername(t.Context(), name); !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatalf("reserved %q resolved to %+v, %v", name, got, err)
		}
	}
	// claimed: the name is free, and a new account takes it.
	claimed := func(t *testing.T, f *fixture, name, old string) {
		t.Helper()
		noError(t, f.auth.Users().CheckUsername(t.Context(), name))
		n, err := f.auth.Users().Create(t.Context(), iam.NewUser{Username: name})
		noError(t, err)
		got, err := f.auth.Users().ResolveUsername(t.Context(), name)
		noError(t, err)
		if n.ID == old || got.ID != n.ID || got.IsAlias {
			t.Fatalf("freed %q went to %+v, resolving to %+v", name, n, got)
		}
	}
	reservation := func(t *testing.T, f *fixture, name string) *time.Time {
		t.Helper()
		var expires *time.Time
		noError(t, f.pool.QueryRow(t.Context(), "SELECT expires_at FROM "+pgx.Identifier{f.schema, "name_claims"}.Sanitize()+" WHERE name=$1 AND NOT canonical", name).Scan(&expires))
		return expires
	}
	deletion := func(t *testing.T, f *fixture, id, state string) time.Time {
		t.Helper()
		var at time.Time
		noError(t, f.pool.QueryRow(t.Context(), "SELECT deleted_at FROM "+pgx.Identifier{f.schema, "account_deletions"}.Sanitize()+" WHERE user_id=$1 AND state=$2", id, state).Scan(&at))
		return at
	}
	reservedUntil := func(t *testing.T, name string, got *time.Time, want time.Time) {
		t.Helper()
		if got == nil || !got.Equal(want) {
			t.Fatalf("%q is reserved until %v, want %v", name, got, want)
		}
	}
	// policy: GET /capabilities and the profile report 90 days.
	policy := func(t *testing.T, f *fixture, token string) {
		t.Helper()
		type deleted struct {
			Mode    string `json:"deleted_name_retention_mode"`
			Seconds int64  `json:"deleted_name_retention_seconds"`
		}
		var caps struct {
			Username struct {
				Policy deleted `json:"former_names"`
			} `json:"username"`
		}
		r := f.call(t, "GET", "/capabilities", "", nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &caps)
		var me struct {
			Naming struct {
				Policy deleted `json:"policy"`
			} `json:"naming"`
		}
		r = f.call(t, "GET", "/me", token, nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &me)
		want := deleted{Mode: "finite", Seconds: 90 * 24 * 60 * 60}
		if caps.Username.Policy != want || me.Naming.Policy != want {
			t.Fatalf("capabilities report deleted names %+v and the profile %+v, want %+v", caps.Username.Policy, me.Naming.Policy, want)
		}
	}
	availability := func(t *testing.T, f *fixture, name string) response {
		t.Helper()
		r := f.call(t, "GET", "/usernames/availability?username="+name, "", nil)
		r.want(t, http.StatusOK, "")
		return r
	}

	t.Run("AK-J38-C01_a_purged_name_is_reserved_until_90_days_after_its_deletion_then_claimable", func(t *testing.T) {
		f := newFixture(t)
		clock := testclock.Wall()
		testclock.Use(f.auth, clock.Now)
		fleet := f.startFleet(t)
		u, live := f.user(t), f.user(t)
		policy(t, f, f.signIn(t, live).AccessToken)
		purge(t, f, u)
		reservedUntil(t, u.Username, reservation(t, f, u.Username), naming.DeletedNameExpiry(deletion(t, f, u.ID, "purged")))

		// An hour before its deadline the name answers exactly as a live
		// account's does, and the cleanup keeps it.
		clock.Advance(naming.DeletedNameReservation - time.Hour)
		taken(t, f, u.Username)
		reserved, held := availability(t, f, u.Username), availability(t, f, live.Username)
		if string(reserved.body) != string(held.body) {
			t.Fatalf("reserved name answered %s, a live name %s", reserved.body, held.body)
		}
		f.retrySweep(t, fleet, "authkit_cleanup_expired_auth_state", "")
		taken(t, f, u.Username)

		clock.Advance(2 * time.Hour)
		var free struct {
			Available bool `json:"available"`
		}
		decode(t, availability(t, f, u.Username).body, &free)
		if !free.Available {
			t.Fatalf("%q is unavailable 90 days after its account's deletion", u.Username)
		}
		claimed(t, f, u.Username, u.ID)
	})

	t.Run("AK-J38-C03_a_purge_dates_the_name_and_any_name_kept_for_good_while_former_names_keep_their_expiry", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		rename := func(u authtest.User, to string) {
			t.Helper()
			_, err := f.auth.Users().Update(t.Context(), f.identity(t, f.signIn(t, u).AccessToken), u.ID, iam.UserUpdate{Username: &to})
			noError(t, err)
		}
		u, legacy := f.user(t), f.user(t)
		former, current := u.Username, "renamed"+u.Username[4:]
		rename(u, current)
		promised := reservation(t, f, former)
		// An earlier release could keep a former name for good.
		kept, moved := legacy.Username, "moved"+legacy.Username[4:]
		rename(legacy, moved)
		_, err := f.pool.Exec(t.Context(), "UPDATE "+pgx.Identifier{f.schema, "name_claims"}.Sanitize()+" SET expires_at=NULL WHERE name=$1", kept)
		noError(t, err)

		purge(t, f, u)
		purge(t, f, legacy)
		for _, name := range []string{current, former, moved, kept} {
			taken(t, f, name)
		}
		reservedUntil(t, current, reservation(t, f, current), naming.DeletedNameExpiry(deletion(t, f, u.ID, "purged")))
		// The former name keeps the 90 days its rename promised.
		if promised == nil {
			t.Fatalf("rename left %q reserved for good", former)
		}
		reservedUntil(t, former, reservation(t, f, former), *promised)
		ended := naming.DeletedNameExpiry(deletion(t, f, legacy.ID, "purged"))
		reservedUntil(t, moved, reservation(t, f, moved), ended)
		reservedUntil(t, kept, reservation(t, f, kept), ended)
	})

	t.Run("AK-J38-C04_the_recovery_window_holds_the_name_and_the_purge_reserves_it_from_the_last_deletion", func(t *testing.T) {
		f := newFixture(t)
		fleet := f.startFleet(t)
		u := f.user(t)
		rows, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		if err := f.auth.Users().CheckUsername(t.Context(), u.Username); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a deleted account's name was free inside its recovery window: %v", err)
		}
		if _, err := f.auth.Users().Create(t.Context(), iam.NewUser{Username: u.Username}); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a new account took a deleted account's name inside its window: %v", err)
		}
		// The real due sweep inside the window purges nothing and frees nothing.
		f.retrySweep(t, fleet, "authkit_account_delete_due", authtest.Issuer)
		if err := f.auth.Users().CheckUsername(t.Context(), u.Username); !errors.Is(err, iam.ErrUsernameInUse) {
			t.Fatalf("a sweep inside the window freed the name: %v", err)
		}
		rows, err = f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		back, err := f.auth.Users().ResolveUsername(t.Context(), u.Username)
		noError(t, err)
		if back.ID != u.ID || back.IsAlias {
			t.Fatalf("restored account's name resolved to %+v", back)
		}
		rows, err = f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		purge(t, f, u)
		taken(t, f, u.Username)
		first, last := deletion(t, f, u.ID, "restored"), deletion(t, f, u.ID, "purged")
		if !last.After(first) {
			t.Fatalf("the purged deletion at %v is not after the restored one at %v", last, first)
		}
		reservedUntil(t, u.Username, reservation(t, f, u.Username), naming.DeletedNameExpiry(last))
	})

	t.Run("AK-J38-C05_an_imported_deletion_frees_its_name_90_days_after_the_deletion_it_records", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		joined, longAgo, lastMonth := now.Add(-400*24*time.Hour), now.Add(-100*24*time.Hour), now.Add(-31*24*time.Hour)
		imported, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{
			{Username: "deletedlongago", CreatedAt: &joined, DeletedAt: &longAgo},
			{Username: "deletedlastmonth", CreatedAt: &joined, DeletedAt: &lastMonth},
		}, iam.ImportOptions{})
		noError(t, err)
		if imported.Inserted != 2 {
			t.Fatalf("deleted accounts imported as %+v", imported.Rows)
		}
		for _, row := range imported.Rows {
			f.purged(t, row.UserID)
		}
		// Its recovery window ended a day ago: 59 of its 90 days are left.
		taken(t, f, "deletedlastmonth")
		reservedUntil(t, "deletedlastmonth", reservation(t, f, "deletedlastmonth"), naming.DeletedNameExpiry(lastMonth))
		// Deleted 100 days ago: free once the purge ends its window.
		claimed(t, f, "deletedlongago", imported.Rows[0].UserID)
	})

	t.Run("AK-J38-C06_the_upgrade_dates_names_earlier_purges_kept_for_good", func(t *testing.T) {
		pool, err := pgxpool.New(t.Context(), os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
		noError(t, err)
		t.Cleanup(pool.Close)
		schema := "critical_" + strings.ReplaceAll(iam.NewTenantID().String(), "-", "")
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
				t.Error(err)
			}
		})
		// The schema as the release before migrated it.
		all, err := migratekit.LoadFromFS(internalmigrations.FS)
		noError(t, err)
		before := slices.IndexFunc(all, func(m migratekit.Migration) bool { return strings.Contains(m.Name, "deleted_names_expire") })
		if before < 0 {
			t.Fatal("no deleted_names_expire migration")
		}
		m, err := migratekit.NewPostgresFromPGXPool(pool, "authkit")
		noError(t, err)
		defer m.Close()
		noError(t, m.WithSchema(schema).WithImmutableMigrations().ApplyMigrations(t.Context(), all[:before]))
		table := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
		exec := func(q interface {
			Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
		}, sql string, args ...any) {
			t.Helper()
			_, err := q.Exec(t.Context(), sql, args...)
			noError(t, err)
		}
		dbNow := func() time.Time {
			t.Helper()
			var at time.Time
			noError(t, pool.QueryRow(t.Context(), "SELECT now()").Scan(&at))
			return at
		}
		expires := func(name string) *time.Time {
			t.Helper()
			var at *time.Time
			noError(t, pool.QueryRow(t.Context(), "SELECT expires_at FROM "+table("name_claims")+" WHERE key=$1", naming.Key(name)).Scan(&at))
			return at
		}
		within := func(name string, from, to time.Time) {
			t.Helper()
			if at := expires(name); at == nil || at.Before(naming.DeletedNameExpiry(from)) || at.After(naming.DeletedNameExpiry(to)) {
				t.Fatalf("%q is reserved until %v, want 90 days after a deletion in [%v, %v]", name, at, from, to)
			}
		}
		tenant := iam.NewTenantID()
		exec(pool, "INSERT INTO "+table("tenants")+" (id, slug) VALUES ($1, $2)", tenant.String(), "names-"+tenant.String()[:8])
		exec(pool, "INSERT INTO "+table("permission_groups")+" (id, persona, tenant_id) VALUES ($1, 'tenant', $1)", tenant.String())
		// A live account, whose former name an earlier release kept for good.
		live := iam.NewTenantID().String()
		tx, err := pool.Begin(t.Context())
		noError(t, err)
		defer tx.Rollback(context.Background())
		exec(tx, "INSERT INTO "+table("users")+" (id, tenant_id, username) VALUES ($1, $2, 'livename')", live, tenant.String())
		claim := "INSERT INTO " + table("name_claims") + " (tenant_id, key, name, owner_id, canonical, expires_at) VALUES ($1, $2, $3, $4, $5, $6)"
		exec(tx, claim, tenant.String(), naming.Key("livename"), "livename", live, true, nil)
		exec(tx, claim, tenant.String(), naming.Key("liveformer"), "liveformer", live, false, nil)
		noError(t, tx.Commit(t.Context()))
		// Purged accounts' names, kept for good: two with their deletion on
		// record, one without, and a former name with its own expiry.
		now := time.Now().UTC().Truncate(time.Microsecond)
		recent, old, unrecorded, dated := iam.NewTenantID().String(), iam.NewTenantID().String(), iam.NewTenantID().String(), iam.NewTenantID().String()
		recentAt, oldAt, datedUntil := now.Add(-10*24*time.Hour), now.Add(-100*24*time.Hour), now.Add(5*24*time.Hour)
		for id, at := range map[string]time.Time{recent: recentAt, old: oldAt} {
			exec(pool, "INSERT INTO "+table("account_deletions")+" (user_id, tenant_id, deleted_at, purge_at, state, purged_at) VALUES ($1, $2, $3, $3, 'purged', $3)", id, tenant.String(), at)
		}
		for name, owner := range map[string]string{"recentname": recent, "oldname": old, "unrecorded": unrecorded} {
			exec(pool, claim, tenant.String(), naming.Key(name), name, owner, false, nil)
		}
		exec(pool, claim, tenant.String(), naming.Key("datedname"), "datedname", dated, false, datedUntil)

		upgraded := dbNow()
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.Database = authkit.DatabaseConfig{Schema: schema, RiverSchema: schema}
			c.DefaultTenantID = tenant
		}))
		reservedUntil(t, "recentname", expires("recentname"), naming.DeletedNameExpiry(recentAt))
		reservedUntil(t, "oldname", expires("oldname"), naming.DeletedNameExpiry(oldAt))
		within("unrecorded", upgraded, dbNow())
		reservedUntil(t, "datedname", expires("datedname"), datedUntil)
		taken(t, f, "recentname")
		taken(t, f, "unrecorded")
		claimed(t, f, "oldname", old)
		if at := expires("liveformer"); at != nil {
			t.Fatalf("the upgrade dated a live account's former name: %v", at)
		}
		alias, err := f.auth.Users().ResolveUsername(t.Context(), "liveformer")
		noError(t, err)
		if alias.ID != live || !alias.IsAlias || alias.AliasExpiresAt != nil {
			t.Fatalf("a live account's former name resolved to %+v", alias)
		}

		// An account row deleted outside the purge reserves its names from
		// the delete.
		from := dbNow()
		exec(pool, "DELETE FROM "+table("users")+" WHERE id=$1", live)
		to := dbNow()
		within("livename", from, to)
		within("liveformer", from, to)
		taken(t, f, "livename")
	})
}

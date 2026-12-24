package critical_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
)

// TestAuditSQLHardening verifies tracker #517 (Database & SQL Performance
// Hardening): decoupled user_login_state writes, ListUsers cursor validation,
// UUID entitlement filtering, cross-tenant user_providers search isolation,
// and migration 0012 schema invariants.
func TestAuditSQLHardening(t *testing.T) {
	t.Parallel()

	t.Run("login_updates_user_login_state_without_touching_users_heap", func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()

		u1 := f.user(t)
		u2 := f.user(t)
		usersTbl := pgx.Identifier{f.schema, "users"}.Sanitize()
		loginStateTbl := pgx.Identifier{f.schema, "user_login_state"}.Sanitize()

		var beforeUpdatedAt time.Time
		var beforeLastLogin *time.Time
		var beforeCTID string
		err := f.pool.QueryRow(ctx,
			`SELECT updated_at, last_login, ctid::text FROM `+usersTbl+` WHERE id = $1`, u1.ID,
		).Scan(&beforeUpdatedAt, &beforeLastLogin, &beforeCTID)
		noError(t, err)
		if beforeLastLogin != nil {
			t.Fatalf("expected nil users.last_login before sign-in, got %v", *beforeLastLogin)
		}

		// Sign in u1: must write ONLY to user_login_state, never updating users.
		_ = f.signIn(t, u1)

		var afterUpdatedAt time.Time
		var afterLastLogin *time.Time
		var afterCTID string
		err = f.pool.QueryRow(ctx,
			`SELECT updated_at, last_login, ctid::text FROM `+usersTbl+` WHERE id = $1`, u1.ID,
		).Scan(&afterUpdatedAt, &afterLastLogin, &afterCTID)
		noError(t, err)
		if !afterUpdatedAt.Equal(beforeUpdatedAt) {
			t.Fatalf("sign-in updated users.updated_at: before=%v after=%v", beforeUpdatedAt, afterUpdatedAt)
		}
		if afterCTID != beforeCTID {
			t.Fatalf("sign-in rewrote users heap tuple: before ctid=%s after ctid=%s", beforeCTID, afterCTID)
		}
		if afterLastLogin != nil {
			t.Fatalf("sign-in wrote users.last_login=%v; expected NULL (writes must go to user_login_state)", *afterLastLogin)
		}

		var stateLastLogin time.Time
		err = f.pool.QueryRow(ctx,
			`SELECT last_login FROM `+loginStateTbl+` WHERE user_id = $1`, u1.ID,
		).Scan(&stateLastLogin)
		noError(t, err)

		// All read projections (by ID, email, username) must reflect user_login_state.
		for name, ref := range map[string]iam.UserRef{
			"by_id":       iam.UserByID(u1.ID),
			"by_email":    iam.UserByEmail(u1.Email),
			"by_username": iam.UserByUsername(u1.Username),
		} {
			got, err := f.auth.Users().Get(ctx, ref)
			noError(t, err)
			if got.LastLogin == nil || !got.LastLogin.Equal(stateLastLogin) {
				t.Fatalf("User(%s).LastLogin = %v, want %v", name, got.LastLogin, stateLastLogin)
			}
		}

		// ListUsers(SortLastLogin, Desc=true) orders signed-in u1 before never-signed-in u2
		// and pages cleanly across NULLS LAST with keyset cursors.
		p1, err := f.auth.Users().List(ctx, iam.UserQuery{
			Sort: iam.UserSortLastLogin,
			Desc: true,
			Page: iam.PageRequest{Limit: 1},
		})
		noError(t, err)
		if len(p1.Items) != 1 || p1.Items[0].User.ID != u1.ID {
			t.Fatalf("page 1 = %+v, want [%s]", p1.Items, u1.ID)
		}
		if p1.Items[0].User.LastLogin == nil || !p1.Items[0].User.LastLogin.Equal(stateLastLogin) {
			t.Fatalf("page 1 LastLogin = %v, want %v", p1.Items[0].User.LastLogin, stateLastLogin)
		}
		if p1.Next == "" {
			t.Fatal("expected Next cursor on page 1")
		}
		p2, err := f.auth.Users().List(ctx, iam.UserQuery{
			Sort: iam.UserSortLastLogin,
			Desc: true,
			Page: iam.PageRequest{Limit: 1, Cursor: p1.Next},
		})
		noError(t, err)
		if len(p2.Items) != 1 || p2.Items[0].User.ID != u2.ID {
			t.Fatalf("page 2 = %+v, want [%s]", p2.Items, u2.ID)
		}
		if p2.Items[0].User.LastLogin != nil {
			t.Fatalf("page 2 untouched user LastLogin = %v, want nil", p2.Items[0].User.LastLogin)
		}

		// Sign in u2 strictly after u1: u2 now sorts first in UserSortLastLogin Desc.
		time.Sleep(5 * time.Millisecond)
		_ = f.signIn(t, u2)
		all, err := f.auth.Users().List(ctx, iam.UserQuery{
			Sort: iam.UserSortLastLogin,
			Desc: true,
		})
		noError(t, err)
		if len(all.Items) != 2 || all.Items[0].User.ID != u2.ID || all.Items[1].User.ID != u1.ID {
			t.Fatalf("sorted after u2 sign-in = [%v], want [%s, %s]", all.Items, u2.ID, u1.ID)
		}
	})

	t.Run("malformed_list_users_cursor_value_returns_400", func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()

		admin := f.user(t)
		authtest.GrantRole(t, f.auth, iam.RootGroup(), iam.UserSubject(admin.ID), f.rootReader)
		adminToken := f.signIn(t, admin).AccessToken

		encodeCursor := func(sort iam.UserSort, desc bool, val string) string {
			raw, err := json.Marshal(map[string]any{
				"s": sort,
				"d": desc,
				"v": val,
				"i": admin.ID,
			})
			noError(t, err)
			return base64.RawURLEncoding.EncodeToString(raw)
		}

		badCases := []struct {
			name string
			sort iam.UserSort
			val  string
		}{
			{"created_at_garbage", iam.UserSortCreatedAt, "not-a-timestamp"},
			{"created_at_empty", iam.UserSortCreatedAt, ""},
			{"last_login_garbage", iam.UserSortLastLogin, "99999-99-99"},
			{"username_nul_byte", iam.UserSortUsername, "alice\x00bob"},
		}
		for _, tc := range badCases {
			cur := encodeCursor(tc.sort, true, tc.val)
			_, err := f.auth.Users().List(ctx, iam.UserQuery{
				Sort: tc.sort,
				Desc: true,
				Page: iam.PageRequest{Cursor: cur},
			})
			if err == nil {
				t.Fatalf("%s: expected invalid_request error, got nil", tc.name)
			}
			ae, ok := iam.AsError(err)
			if !ok || ae.Code() != "invalid_request" || ae.Status() != http.StatusBadRequest || ae.Param() != "cursor" {
				t.Fatalf("%s: got err=%v, want 400 invalid_request param=cursor", tc.name, err)
			}
			path := "/admin/users?sort=" + url.QueryEscape(string(tc.sort)) + "&order=desc&cursor=" + url.QueryEscape(cur)
			f.call(t, "GET", path, adminToken, nil).want(t, http.StatusBadRequest, "invalid_request")
		}

		// Legacy PostgreSQL timestamptz::text cursor format must remain accepted.
		legacy := encodeCursor(iam.UserSortCreatedAt, true, "2026-01-01 00:00:00.123456+00")
		_, err := f.auth.Users().List(ctx, iam.UserQuery{
			Sort: iam.UserSortCreatedAt,
			Desc: true,
			Page: iam.PageRequest{Cursor: legacy},
		})
		noError(t, err)
	})

	t.Run("entitlement_filter_and_cross_tenant_provider_search_isolation", func(t *testing.T) {
		var holders []string
		f := newFixture(t, multiTenant, authtest.WithDeps(func(d *authkit.Deps) {
			d.EntitlementHolders = func(_ context.Context, ent string) ([]string, error) {
				if ent == "pro" {
					return holders, nil
				}
				return nil, nil
			}
		}))
		ctx := t.Context()

		tenantA, tenantB := iam.NewTenantID(), iam.NewTenantID()
		noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: tenantA, Slug: "sql-iso-a"}))
		noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: tenantB, Slug: "sql-iso-b"}))
		viewA, err := f.auth.ForTenant(ctx, tenantA)
		noError(t, err)
		viewB, err := f.auth.ForTenant(ctx, tenantB)
		noError(t, err)

		resA, err := viewA.Imports().Users(ctx, []iam.ImportUser{{
			Email:    "alice-a@example.com",
			Username: "aliceisoa",
			Providers: []iam.ProviderLink{{
				Issuer:   "https://idp.example.com",
				Provider: "idp",
				Subject:  "shared-sub-a",
				Email:    "provider-a@example.com",
			}},
		}}, iam.ImportOptions{})
		noError(t, err)
		if resA.Inserted != 1 {
			t.Fatalf("tenantA import inserted=%d, rows=%+v", resA.Inserted, resA.Rows)
		}
		userAID := resA.Rows[0].UserID

		resB, err := viewB.Imports().Users(ctx, []iam.ImportUser{{
			Email:    "bob-b@example.com",
			Username: "bobisob",
			Providers: []iam.ProviderLink{{
				Issuer:   "https://idp.example.com",
				Provider: "idp",
				Subject:  "secret-tenantb-sub",
				Email:    "provider-b@example.com",
			}},
		}}, iam.ImportOptions{})
		noError(t, err)
		if resB.Inserted != 1 {
			t.Fatalf("tenantB import inserted=%d, rows=%+v", resB.Inserted, resB.Rows)
		}
		userBID := resB.Rows[0].UserID

		// Cross-tenant search by provider subject or email must never match tenantB from tenantA.
		for _, q := range []string{"secret-tenantb-sub", "provider-b@example.com"} {
			pageA, err := viewA.Users().List(ctx, iam.UserQuery{Search: q})
			noError(t, err)
			if len(pageA.Items) != 0 {
				t.Fatalf("tenantA search %q returned %+v, want empty", q, pageA.Items)
			}
			pageB, err := viewB.Users().List(ctx, iam.UserQuery{Search: q})
			noError(t, err)
			if len(pageB.Items) != 1 || pageB.Items[0].User.ID != userBID {
				t.Fatalf("tenantB search %q returned %+v, want [%s]", q, pageB.Items, userBID)
			}
		}

		// Entitlement filter with mixed valid UUIDs, cross-tenant UUID, and non-UUID garbage
		// must succeed via ::uuid[] filtering and return only tenantA's matching holder.
		holders = []string{userAID, "not-a-uuid", userBID, ""}
		entPage, err := viewA.Users().List(ctx, iam.UserQuery{Entitlement: "pro"})
		noError(t, err)
		if len(entPage.Items) != 1 || entPage.Items[0].User.ID != userAID {
			t.Fatalf("tenantA entitlement filter returned %+v, want [%s]", entPage.Items, userAID)
		}
	})

	t.Run("migration_0017_eventlog_flush_scans_linearly", func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()
		pending := pgx.Identifier{f.schema, "eventlog_pending"}.Sanitize()
		// Rows the flush and its later per-row firings read from the pending
		// table and its indexes, dead index entries included.
		scanned := func(n int) int64 {
			tx, err := f.pool.Begin(ctx)
			noError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `INSERT INTO `+pending+` (source,scope,id,event_source,event_type,version,occurred_at,data)
SELECT 'audit', 'flush', 'e' || g, 'audit', 'audit.flush', 1, now(), '{}'::jsonb FROM generate_series(1, $1::int) g`, n)
			noError(t, err)
			read := func() int64 {
				var rows int64
				noError(t, tx.QueryRow(ctx, `SELECT sum(pg_stat_get_xact_tuples_returned(oid))::bigint FROM pg_class
WHERE oid = $1::regclass OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = $1::regclass)`, pending).Scan(&rows))
				return rows
			}
			before := read()
			_, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`)
			noError(t, err)
			return read() - before
		}
		small, large := scanned(500), scanned(2000)
		// Linear work reads about 4x as many rows for 4x the events; per-row
		// rescans of the transaction's pending rows read about 16x.
		if large > 8*small {
			t.Fatalf("flushing 2000 events read %d pending rows, 500 read %d: not linear", large, small)
		}
	})

	t.Run("migration_0012_schema_hardening_invariants", func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()

		// Verify dropped indexes do not exist and new/retained indexes exist.
		rows, err := f.pool.Query(ctx,
			`SELECT indexname FROM pg_indexes WHERE schemaname = $1`, f.schema)
		noError(t, err)
		indexes := map[string]bool{}
		for rows.Next() {
			var name string
			noError(t, rows.Scan(&name))
			indexes[name] = true
		}
		noError(t, rows.Err())
		rows.Close()

		for _, gone := range []string{
			"users_admin_tenant_last_login_idx",
			"users_admin_last_login_idx",
			"users_tenant_username_uidx",
			"account_registration_invites_tenant_email_idx",
		} {
			if indexes[gone] {
				t.Fatalf("expected index %s to be dropped by 0012", gone)
			}
		}
		for _, want := range []string{
			"user_login_state_tenant_last_login_idx",
			"users_admin_tenant_created_idx",
			"users_admin_tenant_username_idx",
			"users_admin_tenant_email_idx",
			"users_admin_tenant_banned_idx",
			"users_admin_tenant_deleted_idx",
			"group_user_roles_group_idx",
			"provisioning_targets_tenant_idx",
			"provisioning_changes_retrying_idx",
			"account_deletion_deliveries_deletion_idx",
			"account_deletion_deliveries_pending_issuer_idx",
			"account_registration_invites_group_email_pending_idx",
			"session_events_user_occurred_id_idx",
			"api_keys_group_idx",
			"remote_applications_group_idx",
			"group_invite_links_group_idx",
			"account_registration_invites_group_idx",
			"user_providers_subject_idx",
			"user_providers_email_lower_idx",
			"user_providers_username_lower_idx",
		} {
			if !indexes[want] {
				t.Fatalf("expected index %s to exist after 0012", want)
			}
		}

		// Verify the 5 dead SCIM reconciliation columns are dropped.
		for _, dead := range [][2]string{
			{"provisioning_targets", "reconciled_at"},
			{"provisioning_targets", "reconcile_started_at"},
			{"provisioning_targets", "reconcile_next_index"},
			{"provisioning_targets", "reconcile_listed_at"},
			{"provisioning_resources", "seen_at"},
		} {
			var exists bool
			err := f.pool.QueryRow(ctx,
				`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 AND column_name = $3)`,
				f.schema, dead[0], dead[1],
			).Scan(&exists)
			noError(t, err)
			if exists {
				t.Fatalf("expected dead column %s.%s to be dropped", dead[0], dead[1])
			}
		}

		// Verify redundant FKs are dropped (1 composite tenant FK remains on each table).
		for _, tbl := range []string{"user_providers", "provisioning_changes", "provisioning_resources"} {
			var fkCount int
			err := f.pool.QueryRow(ctx,
				`SELECT count(*) FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid JOIN pg_namespace n ON n.oid = r.relnamespace
				 WHERE n.nspname = $1 AND r.relname = $2 AND c.contype = 'f'`,
				f.schema, tbl,
			).Scan(&fkCount)
			noError(t, err)
			if fkCount != 1 {
				t.Fatalf("%s has %d FKs, want 1 (redundant FK should be dropped)", tbl, fkCount)
			}
		}

		// Verify HOT fillfactor and autovacuum tuning on high-churn tables.
		for _, tbl := range []string{"user_login_state", "ephemeral_kv", "eventlog_pending", "provisioning_changes", "refresh_sessions"} {
			var opts []string
			err := f.pool.QueryRow(ctx,
				`SELECT COALESCE(c.reloptions, '{}') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
				 WHERE n.nspname = $1 AND c.relname = $2`,
				f.schema, tbl,
			).Scan(&opts)
			noError(t, err)
			if !slices.Contains(opts, "fillfactor=80") || !slices.Contains(opts, "autovacuum_vacuum_scale_factor=0.02") {
				t.Fatalf("%s reloptions = %v, want fillfactor=80 and autovacuum_vacuum_scale_factor=0.02", tbl, opts)
			}
		}
	})

	t.Run("group_oauth_client_redirect_origins_cors_and_sync", func(t *testing.T) {
		var merchant iam.Persona
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.OAuthClients).Persona
		}))
		ctx := t.Context()

		g, err := f.auth.Groups().Create(ctx, iam.NewGroup{Persona: merchant})
		noError(t, err)
		ref := iam.GroupByID(g.ID)

		created, err := f.auth.OAuth().CreateClient(ctx, iam.SystemIdentity(), ref, iam.NewOAuthClient{
			ClientName: "CORS Client",
			RedirectURIs: []string{
				"https://app.example/cb1",
				"https://app.example/cb2?mode=popup",
				"https://port.example:8443/callback",
				"https://bare.example",
				"http://[::1]:8080/callback",
			},
			TokenEndpointAuthMethod: iam.OAuthClientNone,
			Scope:                   "openid",
		})
		noError(t, err)

		// Trigger must materialize sorted, distinct scheme://host[:port] origins.
		clientsTbl := pgx.Identifier{f.schema, "group_oauth_clients"}.Sanitize()
		var storedOrigins []string
		err = f.pool.QueryRow(ctx,
			`SELECT redirect_origins FROM `+clientsTbl+` WHERE client_id = $1`, created.ClientID,
		).Scan(&storedOrigins)
		noError(t, err)
		wantOrigins := []string{
			"http://[::1]:8080",
			"https://app.example",
			"https://bare.example",
			"https://port.example:8443",
		}
		if !slices.Equal(storedOrigins, wantOrigins) {
			t.Fatalf("redirect_origins = %v, want %v", storedOrigins, wantOrigins)
		}

		checkCORS := func(origin string, wantAllowed bool) {
			t.Helper()
			r := wire(t, f.server.Client(), http.MethodOptions, f.server.URL+"/oauth2/token", "", "", "", http.Header{
				"Origin":                        {origin},
				"Access-Control-Request-Method": {http.MethodPost},
			})
			r.want(t, http.StatusNoContent, "")
			got := r.header.Get("Access-Control-Allow-Origin")
			want := ""
			if wantAllowed {
				want = origin
			}
			if got != want {
				t.Fatalf("OPTIONS /oauth2/token Origin=%q: Access-Control-Allow-Origin=%q, want %q", origin, got, want)
			}
		}

		for _, okOrigin := range wantOrigins {
			checkCORS(okOrigin, true)
		}
		for _, badOrigin := range []string{
			"https://app.example.evil.com",
			"https://port.example",
			"https://app.example/cb1",
			"https://unknown.example",
		} {
			checkCORS(badOrigin, false)
		}

		// Updating redirect_uris refreshes redirect_origins via trigger.
		moved := []string{"https://moved.example/oauth/callback"}
		_, err = f.auth.OAuth().UpdateClient(ctx, iam.SystemIdentity(), ref, created.ClientID, iam.OAuthClientUpdate{
			RedirectURIs: &moved,
		})
		noError(t, err)
		checkCORS("https://app.example", false)
		checkCORS("https://moved.example", true)

		// Disabling the client drops it from the partial GIN index and CORS check.
		disabled := true
		_, err = f.auth.OAuth().UpdateClient(ctx, iam.SystemIdentity(), ref, created.ClientID, iam.OAuthClientUpdate{
			Disabled: &disabled,
		})
		noError(t, err)
		checkCORS("https://moved.example", false)

		// Re-enabling restores CORS; soft-deleting the group revokes it.
		disabled = false
		_, err = f.auth.OAuth().UpdateClient(ctx, iam.SystemIdentity(), ref, created.ClientID, iam.OAuthClientUpdate{
			Disabled: &disabled,
		})
		noError(t, err)
		checkCORS("https://moved.example", true)
		noError(t, f.auth.Groups().Delete(ctx, ref))
		checkCORS("https://moved.example", false)
	})

	t.Run("remote_users_trgm_search_and_migration_0013_indexes", func(t *testing.T) {
		var merchant iam.Persona
		f := newFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			merchant = c.Roles.Persona("merchant", authkit.RemoteApplications).Persona
		}))
		ctx := t.Context()

		for _, idx := range []string{
			"group_oauth_clients_redirect_origins_idx",
			"remote_users_search_trgm_idx",
		} {
			var exists bool
			err := f.pool.QueryRow(ctx,
				`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = $2)`,
				f.schema, idx,
			).Scan(&exists)
			noError(t, err)
			if !exists {
				t.Fatalf("expected index %s to exist after migration 0013", idx)
			}
		}

		g, err := f.auth.Groups().Create(ctx, iam.NewGroup{Persona: merchant})
		noError(t, err)
		ref := iam.GroupByID(g.ID)
		const issuer = "https://idp-trgm.example"
		_, err = f.auth.RemoteApps().Upsert(ctx, iam.SystemIdentity(), ref, iam.RemoteApplication{
			Issuer:  issuer,
			JWKSURI: issuer + "/.well-known/jwks.json",
			Enabled: true,
		})
		noError(t, err)

		remoteTbl := pgx.Identifier{f.schema, "remote_users"}.Sanitize()
		_, err = f.pool.Exec(ctx, `
			INSERT INTO `+remoteTbl+`
				(permission_group_id, issuer, subject, user_name, email, display_name, name_formatted, given_name, family_name, active)
			VALUES
				($1, $2, 'sub-active', 'ZephyrHandle', 'quartz.person@example.com', 'Boreal Display', 'Formatted Solstice', 'Aurelia', 'Vancewood', true),
				($1, $2, 'sub-inactive', 'ZephyrInactive', 'inactive.quartz@example.com', 'Inactive Display', 'Inactive Solstice', 'InactiveAurelia', 'InactiveVancewood', false),
				($1, 'https://other-idp.example', 'sub-other', 'ZephyrOther', 'other.quartz@example.com', 'Other Display', 'Other Solstice', 'OtherAurelia', 'OtherVancewood', true)
		`, g.ID, issuer)
		noError(t, err)

		lookup := f.auth.RemoteUserInfo(ref, issuer)
		for _, q := range []string{"zephyr", "QUARTZ.PERSON", "boreal", "solstice", "aurel", "vance"} {
			got, err := lookup.Search(ctx, q, 20)
			noError(t, err)
			if len(got) != 1 || got[0].ID != "sub-active" {
				t.Fatalf("RemoteUserInfo.Search(%q) = %+v, want [sub-active]", q, got)
			}
		}
		got, err := lookup.Search(ctx, "inactive", 20)
		noError(t, err)
		if len(got) != 0 {
			t.Fatalf("RemoteUserInfo.Search(inactive) = %+v, want empty", got)
		}
	})
}

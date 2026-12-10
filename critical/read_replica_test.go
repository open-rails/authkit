package critical_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
)

type poolQueryCounter struct {
	queries atomic.Int64
}

func (c *poolQueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	// Ignore connection-setup search_path assertions fired lazily on new connections.
	if !strings.Contains(data.SQL, "set_config('search_path'") {
		c.queries.Add(1)
	}
	return ctx
}

func (c *poolQueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (c *poolQueryCounter) reset() int64 { return c.queries.Swap(0) }
func (c *poolQueryCounter) load() int64  { return c.queries.Load() }

func readReplicaPool(t *testing.T, readOnly bool) (*pgxpool.Pool, *poolQueryCounter) {
	t.Helper()
	dsn := os.Getenv("AUTHKIT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("critical journeys require AUTHKIT_TEST_DATABASE_URL; skipping is not qualification")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	noError(t, err)
	counter := &poolQueryCounter{}
	cfg.ConnConfig.Tracer = counter
	if readOnly {
		if cfg.ConnConfig.RuntimeParams == nil {
			cfg.ConnConfig.RuntimeParams = map[string]string{}
		}
		cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	noError(t, err)
	t.Cleanup(pool.Close)
	return pool, counter
}

func TestCriticalReadReplica(t *testing.T) {
	t.Run("AK-J57-C01_pure_read_only_directory_and_analytics_queries_route_to_PostgresRead_while_writes_and_auth_stay_on_Postgres", func(t *testing.T) {
		primaryPool, primaryCount := readReplicaPool(t, false)
		readPool, readCount := readReplicaPool(t, true)

		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.Postgres = primaryPool
			d.PostgresRead = readPool
		}))
		// Boot, migrations and root-group setup must never use PostgresRead.
		if got := readCount.load(); got != 0 {
			t.Fatalf("boot/migrations executed %d queries on PostgresRead, want 0", got)
		}

		reset := func() {
			primaryCount.reset()
			readCount.reset()
		}
		wantPrimaryOnly := func(op string) {
			t.Helper()
			if primaryCount.load() == 0 {
				t.Fatalf("%s executed 0 queries on primary Postgres", op)
			}
			if got := readCount.load(); got != 0 {
				t.Fatalf("%s executed %d queries on PostgresRead, want 0", op, got)
			}
		}
		wantReadOnly := func(op string) {
			t.Helper()
			if readCount.load() == 0 {
				t.Fatalf("%s executed 0 queries on PostgresRead", op)
			}
			if got := primaryCount.load(); got != 0 {
				t.Fatalf("%s executed %d queries on primary Postgres, want 0", op, got)
			}
		}

		// Writes and auth-critical flows stay strictly on primary Postgres.
		reset()
		u := f.user(t)
		wantPrimaryOnly("CreateUser")

		reset()
		formerName := u.Username
		renamedName := formerName + "r"
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Username: &renamedName})
		noError(t, err)
		wantPrimaryOnly("UpdateUser rename")

		reset()
		group, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: f.shop.Persona})
		noError(t, err)
		_, err = f.auth.Groups().SetRole(t.Context(), iam.SystemIdentity(), iam.GroupByID(group.ID), iam.UserSubject(u.ID), f.writer)
		noError(t, err)
		wantPrimaryOnly("CreateGroup+SetRole")

		reset()
		loginResp, err := f.request(t.Context(), "POST", "/password/login", "", map[string]string{
			"identifier": renamedName,
			"password":   u.Password,
		})
		noError(t, err)
		token := tokensFrom(t, loginResp, u.ID).AccessToken
		wantPrimaryOnly("POST /password/login by username")

		reset()
		f.call(t, "GET", "/me", token, nil).want(t, http.StatusOK, "")
		wantPrimaryOnly("GET /me")

		reset()
		gotUser, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if gotUser.Username != renamedName {
			t.Fatalf("Users().Get returned username %q, want %q", gotUser.Username, renamedName)
		}
		wantPrimaryOnly("Users().Get")

		reset()
		if err := f.auth.Users().CheckUsername(t.Context(), renamedName); err == nil {
			t.Fatalf("CheckUsername(%q) unexpectedly succeeded for taken name", renamedName)
		}
		wantPrimaryOnly("CheckUsername")

		// Pure read-only directory, search, public lookup and analytics queries route to PostgresRead.
		reset()
		usersPage, err := f.auth.Users().List(t.Context(), iam.UserQuery{
			Status: iam.UserStatusLive,
			Total:  true,
			Search: renamedName[:5],
		})
		noError(t, err)
		if len(usersPage.Items) != 1 || usersPage.Items[0].ID != u.ID || usersPage.Total == nil || *usersPage.Total != 1 {
			t.Fatalf("ListUsers = %+v, want 1 item (%s)", usersPage, u.ID)
		}
		wantReadOnly("ListUsers (created_at + Total + Search)")

		reset()
		byLoginPage, err := f.auth.Users().List(t.Context(), iam.UserQuery{
			Status: iam.UserStatusLive,
			Sort:   iam.UserSortLastLogin,
			Desc:   true,
		})
		noError(t, err)
		if len(byLoginPage.Items) != 1 || byLoginPage.Items[0].ID != u.ID {
			t.Fatalf("ListUsers(last_login) = %+v, want %s", byLoginPage, u.ID)
		}
		wantReadOnly("ListUsers (last_login)")

		reset()
		metrics, err := f.auth.Users().Metrics(t.Context(), iam.UserMetricsQuery{})
		noError(t, err)
		if len(metrics.Days) == 0 || metrics.WeeklyActive < 1 {
			t.Fatalf("UserMetrics = %+v, want non-empty days and WeeklyActive >= 1", metrics)
		}
		wantReadOnly("UserMetrics")

		reset()
		reservations, err := f.auth.Users().NameReservations(t.Context(), iam.NameReservationQuery{Holds: []iam.NameHold{iam.NameHoldFormer}})
		noError(t, err)
		if len(reservations.Items) != 1 || reservations.Items[0].Name != formerName {
			t.Fatalf("NameReservations = %+v, want former name %q", reservations.Items, formerName)
		}
		wantReadOnly("NameReservations")

		reset()
		pubUsers, err := f.auth.Users().Public(t.Context(), []string{u.ID})
		noError(t, err)
		if pubUsers[u.ID].Username != renamedName {
			t.Fatalf("PublicUsers[%s] = %+v, want username %q", u.ID, pubUsers[u.ID], renamedName)
		}
		wantReadOnly("PublicUsers")

		reset()
		resolved, err := f.auth.Users().ResolveUsername(t.Context(), formerName)
		noError(t, err)
		if resolved.ID != u.ID || !resolved.IsAlias || resolved.CanonicalName != renamedName {
			t.Fatalf("ResolveUsername(%q) = %+v, want alias of %s (%q)", formerName, resolved, u.ID, renamedName)
		}
		wantReadOnly("ResolveUsername")

		reset()
		uiMap, err := f.auth.UserInfo().Get(t.Context(), []string{u.ID})
		noError(t, err)
		if uiMap[u.ID].Username != renamedName {
			t.Fatalf("UserInfo().Get = %+v, want %q", uiMap, renamedName)
		}
		wantReadOnly("UserInfo().Get")

		reset()
		uiSearch, err := f.auth.UserInfo().Search(t.Context(), renamedName[:5], 10)
		noError(t, err)
		if len(uiSearch) != 1 || uiSearch[0].ID != u.ID {
			t.Fatalf("UserInfo().Search = %+v, want %s", uiSearch, u.ID)
		}
		wantReadOnly("UserInfo().Search")

		reset()
		groupsPage, err := f.auth.Groups().List(t.Context(), iam.GroupQuery{Persona: f.shop.Persona})
		noError(t, err)
		if len(groupsPage.Items) != 1 || groupsPage.Items[0].ID != group.ID {
			t.Fatalf("ListGroups = %+v, want %s", groupsPage.Items, group.ID)
		}
		wantReadOnly("ListGroups")

		reset()
		membersPage, err := f.auth.Groups().Members(t.Context(), iam.GroupByID(group.ID), iam.MemberQuery{WithUsers: true})
		noError(t, err)
		if len(membersPage.Items) != 1 || membersPage.Items[0].Subject.ID != u.ID || membersPage.Items[0].User == nil {
			t.Fatalf("ListGroupMembers = %+v, want %s with User", membersPage.Items, u.ID)
		}
		wantReadOnly("ListGroupMembers")

		// Transactional ListGroupMembers (InTx) must stay on the caller's primary transaction.
		reset()
		tx, err := primaryPool.Begin(t.Context())
		noError(t, err)
		txMembers, err := f.auth.InTx(tx).ListGroupMembers(t.Context(), iam.GroupByID(group.ID), iam.MemberQuery{WithUsers: true})
		noError(t, err)
		noError(t, tx.Commit(t.Context()))
		if len(txMembers.Items) != 1 || txMembers.Items[0].Subject.ID != u.ID {
			t.Fatalf("InTx.ListGroupMembers = %+v, want %s", txMembers.Items, u.ID)
		}
		wantPrimaryOnly("InTx.ListGroupMembers")

		reset()
		memberships, err := f.auth.Groups().Memberships(t.Context(), iam.UserSubject(u.ID), iam.PageRequest{})
		noError(t, err)
		if len(memberships.Items) != 1 || memberships.Items[0].Group.ID != group.ID {
			t.Fatalf("ListMemberships = %+v, want %s", memberships.Items, group.ID)
		}
		wantReadOnly("ListMemberships")

		reset()
		eventsPage, err := f.auth.Sessions().Events(t.Context(), u.ID, iam.SessionEventQuery{})
		noError(t, err)
		if len(eventsPage.Items) == 0 {
			t.Fatalf("ListSessionEvents returned 0 events after login")
		}
		wantReadOnly("ListSessionEvents")

		// SCIM 2.0 read-only service provider routes to PostgresRead.
		const scimSecret = "read-replica-scim-secret"
		sum := sha256.Sum256([]byte(scimSecret))
		scimPrimary, scimPrimaryCount := readReplicaPool(t, false)
		scimRead, scimReadCount := readReplicaPool(t, true)
		as := authtest.NewAuthorizationServer(t,
			authtest.WithConfig(func(c *authkit.Config) {
				scimRes := strings.TrimRight(c.Issuer, "/") + "/scim/v2"
				c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{
					ID:           "replica-scim-reader",
					SecretSHA256: hex.EncodeToString(sum[:]),
					GrantTypes:   []authkit.OAuthGrantType{authkit.GrantClientCredentials},
					Resources:    []string{scimRes},
				}}
			}),
			authtest.WithDeps(func(d *authkit.Deps) {
				d.Postgres = scimPrimary
				d.PostgresRead = scimRead
			}),
		)
		scimUser := authtest.NewUser(t, as.Client)
		tokens := as.ClientCredentials(t, "replica-scim-reader", scimSecret, as.URL+"/scim/v2", []string{"scim:read"}, nil)
		httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

		scimPrimaryCount.reset()
		scimReadCount.reset()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, as.URL+"/scim/v2/Users", nil)
		noError(t, err)
		req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
		resp, err := httpClient.Do(req)
		noError(t, err)
		var scimList struct {
			TotalResults int `json:"totalResults"`
		}
		noError(t, json.NewDecoder(resp.Body).Decode(&scimList))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || scimList.TotalResults != 1 {
			t.Fatalf("GET /scim/v2/Users: status=%d total=%d", resp.StatusCode, scimList.TotalResults)
		}
		if scimReadCount.load() == 0 || scimPrimaryCount.load() != 0 {
			t.Fatalf("GET /scim/v2/Users: read=%d primary=%d, want read>0 primary=0", scimReadCount.load(), scimPrimaryCount.load())
		}

		scimPrimaryCount.reset()
		scimReadCount.reset()
		req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, as.URL+"/scim/v2/Users/"+scimUser.ID, nil)
		noError(t, err)
		req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
		resp, err = httpClient.Do(req)
		noError(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /scim/v2/Users/%s: status=%d", scimUser.ID, resp.StatusCode)
		}
		if scimReadCount.load() == 0 || scimPrimaryCount.load() != 0 {
			t.Fatalf("GET /scim/v2/Users/{id}: read=%d primary=%d, want read>0 primary=0", scimReadCount.load(), scimPrimaryCount.load())
		}

		// Closing the AuthKit client must never close the host's PostgresRead pool.
		noError(t, f.auth.Close(t.Context()))
		noError(t, readPool.Ping(t.Context()))
	})

	t.Run("AK-J57-C02_nil_PostgresRead_falls_back_cleanly_to_Postgres", func(t *testing.T) {
		primaryPool, primaryCount := readReplicaPool(t, false)
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.Postgres = primaryPool
			d.PostgresRead = nil
		}))

		u := f.user(t)
		formerName := u.Username
		renamedName := formerName + "r"
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{Username: &renamedName})
		noError(t, err)
		group, err := f.auth.Groups().Create(t.Context(), iam.NewGroup{Persona: f.shop.Persona})
		noError(t, err)
		_, err = f.auth.Groups().SetRole(t.Context(), iam.SystemIdentity(), iam.GroupByID(group.ID), iam.UserSubject(u.ID), f.writer)
		noError(t, err)

		primaryCount.reset()
		page, err := f.auth.Users().List(t.Context(), iam.UserQuery{Status: iam.UserStatusLive, Total: true})
		noError(t, err)
		if len(page.Items) != 1 || page.Items[0].ID != u.ID {
			t.Fatalf("ListUsers fallback = %+v", page)
		}
		_, err = f.auth.Users().Metrics(t.Context(), iam.UserMetricsQuery{})
		noError(t, err)
		res, err := f.auth.Users().NameReservations(t.Context(), iam.NameReservationQuery{})
		noError(t, err)
		if len(res.Items) != 1 {
			t.Fatalf("NameReservations fallback = %+v", res.Items)
		}
		pub, err := f.auth.Users().Public(t.Context(), []string{u.ID})
		noError(t, err)
		if pub[u.ID].Username != renamedName {
			t.Fatalf("PublicUsers fallback = %+v", pub)
		}
		resolved, err := f.auth.Users().ResolveUsername(t.Context(), formerName)
		noError(t, err)
		if resolved.ID != u.ID {
			t.Fatalf("ResolveUsername fallback = %+v", resolved)
		}
		uiSearch, err := f.auth.UserInfo().Search(t.Context(), renamedName[:5], 10)
		noError(t, err)
		if len(uiSearch) != 1 {
			t.Fatalf("UserInfo().Search fallback = %+v", uiSearch)
		}
		groups, err := f.auth.Groups().List(t.Context(), iam.GroupQuery{Persona: f.shop.Persona})
		noError(t, err)
		if len(groups.Items) != 1 {
			t.Fatalf("ListGroups fallback = %+v", groups.Items)
		}
		members, err := f.auth.Groups().Members(t.Context(), iam.GroupByID(group.ID), iam.MemberQuery{WithUsers: true})
		noError(t, err)
		if len(members.Items) != 1 {
			t.Fatalf("ListGroupMembers fallback = %+v", members.Items)
		}
		memberships, err := f.auth.Groups().Memberships(t.Context(), iam.UserSubject(u.ID), iam.PageRequest{})
		noError(t, err)
		if len(memberships.Items) != 1 {
			t.Fatalf("ListMemberships fallback = %+v", memberships.Items)
		}
		if primaryCount.load() == 0 {
			t.Fatal("expected fallback queries to execute on primary Postgres")
		}
	})
}

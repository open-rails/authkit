package critical_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

type sqlRecord struct {
	name string
	sql  string
}

type sqlRecorder struct {
	mu      sync.Mutex
	records []sqlRecord
}

func (r *sqlRecorder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "set_config('search_path'") {
		return ctx
	}
	name := ""
	if strings.HasPrefix(data.SQL, "-- name: ") {
		name, _, _ = strings.Cut(strings.TrimPrefix(data.SQL, "-- name: "), " ")
	}
	r.mu.Lock()
	r.records = append(r.records, sqlRecord{name: name, sql: data.SQL})
	r.mu.Unlock()
	return ctx
}

func (*sqlRecorder) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (r *sqlRecorder) reset() {
	r.mu.Lock()
	r.records = nil
	r.mu.Unlock()
}

func (r *sqlRecorder) snapshot() []sqlRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sqlRecord(nil), r.records...)
}

func newRecordedFixture(t *testing.T, options ...authtest.Option) (*fixture, *sqlRecorder) {
	t.Helper()
	dsn := os.Getenv("AUTHKIT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("critical journeys require AUTHKIT_TEST_DATABASE_URL; skipping is not qualification")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	noError(t, err)
	rec := &sqlRecorder{}
	cfg.ConnConfig.Tracer = rec
	cfg.MaxConns = max(cfg.MaxConns, 8)
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	noError(t, err)
	t.Cleanup(pool.Close)
	opts := append([]authtest.Option{authtest.WithDeps(func(d *authkit.Deps) { d.Postgres = pool })}, options...)
	return newFixture(t, opts...), rec
}

func countQuery(records []sqlRecord, name string) int {
	n := 0
	for _, r := range records {
		if r.name == name {
			n++
		}
	}
	return n
}

func queryNames(records []sqlRecord) []string {
	out := make([]string, len(records))
	for i, r := range records {
		if r.name != "" {
			out[i] = r.name
		} else {
			out[i] = r.sql
		}
	}
	return out
}

func TestCriticalQueryEfficiency(t *testing.T) {
	t.Run("AK-J58-C01_authenticate_and_can_memoize_liveness_and_mfa_without_duplicate_queries", func(t *testing.T) {
		f, rec := newRecordedFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.TwoFactor = iam.TwoFactorOptional
		}))
		g, _, _ := f.ownedGroup(t)
		u := f.user(t)
		f.grant(t, g, u, f.reader)
		tok := f.signIn(t, u)
		scope, err := f.auth.Scope(t.Context(), iam.GroupByID(g.ID))
		noError(t, err)

		makeReq := func() *http.Request {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.server.URL+"/resource", nil)
			noError(t, err)
			authorize(t, r, tok.AccessToken)
			return r
		}

		// Warm up intra-day activity dedup and connection pool.
		vWarm, err := f.auth.Authenticator().Authenticate(makeReq())
		noError(t, err)
		_, err = vWarm.(auth.PermissionChecker).Can(t.Context(), scope, f.read.String())
		noError(t, err)

		// Measured run: Authenticate followed by two Can() calls on the same Verified.
		rec.reset()
		v, err := f.auth.Authenticator().Authenticate(makeReq())
		noError(t, err)
		allowedRead, err := v.(auth.PermissionChecker).Can(t.Context(), scope, f.read.String())
		noError(t, err)
		allowedWrite, err := v.(auth.PermissionChecker).Can(t.Context(), scope, f.write.String())
		noError(t, err)
		records := rec.snapshot()

		if !allowedRead || allowedWrite {
			t.Fatalf("unexpected permissions: read=%v write=%v", allowedRead, allowedWrite)
		}
		if v.Identity().Username != u.Username || v.Identity().Email != u.Email {
			t.Fatalf("Authenticate did not populate contact from session check: got email=%q username=%q, want email=%q username=%q",
				v.Identity().Email, v.Identity().Username, u.Email, u.Username)
		}
		if got := countQuery(records, "AccountSessionLive"); got != 1 {
			t.Fatalf("Authenticate + 2x Can ran AccountSessionLive %d times, want 1: %v", got, queryNames(records))
		}
		if got := countQuery(records, "UserMFAPolicy"); got != 1 {
			t.Fatalf("Authenticate + 2x Can ran UserMFAPolicy %d times, want 1: %v", got, queryNames(records))
		}
		if got := countQuery(records, "AuthorityGroup"); got != 1 {
			t.Fatalf("Authenticate + 2x Can ran AuthorityGroup %d times, want 1: %v", got, queryNames(records))
		}
		if got := countQuery(records, "GroupUserAssignmentsForGroups"); got != 1 {
			t.Fatalf("Authenticate + 2x Can ran GroupUserAssignmentsForGroups %d times, want 1: %v", got, queryNames(records))
		}
		if got := countQuery(records, "TenantUserByID"); got != 0 {
			t.Fatalf("Authenticate ran TenantUserByID %d times, want 0: %v", got, queryNames(records))
		}

		// WithRequestMemo shares one memo across Authenticate -> CanBatch -> Can -> CanDirect -> EffectivePermissions
		// AND multi-scope RequireAnyPermission resolves all target groups in ONE GrantsOnGroups query.
		g2, _, _ := f.ownedGroup(t)
		scope2, err := f.auth.Scope(t.Context(), iam.GroupByID(g2.ID))
		noError(t, err)
		rootScope, err := f.auth.Scope(t.Context(), iam.RootGroup())
		noError(t, err)

		rec.reset()
		var memoPerms map[string][]iam.Perm
		var batchRes []bool
		var assignedScopes []auth.Scope
		var memoErr error
		verify.WithRequestMemo(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			var v2 auth.Verified
			v2, memoErr = f.auth.Authenticator().Authenticate(r)
			if memoErr != nil {
				return
			}
			batchRes, memoErr = v2.(auth.BatchPermissionChecker).CanBatch(r.Context(), []auth.PermissionCheck{
				{Scope: rootScope, Permission: f.read.String()},
				{Scope: scope2, Permission: f.read.String()},
				{Scope: scope, Permission: f.read.String()},
				{Scope: scope, Permission: f.read.String(), Direct: true},
				{Scope: scope, Permission: f.write.String()},
			})
			if memoErr != nil {
				return
			}
			// Subsequent Can, CanDirect, and EffectivePermissions on the same groups hit reqmemo in 0 extra grant queries.
			if _, memoErr = v2.(auth.PermissionChecker).Can(r.Context(), scope, f.read.String()); memoErr != nil {
				return
			}
			if _, memoErr = v2.(auth.DirectPermissionChecker).CanDirect(r.Context(), scope, f.read.String()); memoErr != nil {
				return
			}
			memoPerms, memoErr = f.auth.EffectivePermissions(r.Context(), v2.Identity(), []iam.GroupRef{iam.GroupByID(g.ID), iam.GroupByID(g2.ID)})
			if memoErr != nil {
				return
			}
			assignedScopes, memoErr = v2.(auth.ScopeLister).AssignedScopes(r.Context())
		})).ServeHTTP(nil, makeReq())
		noError(t, memoErr)
		if len(batchRes) != 5 || batchRes[0] || batchRes[1] || !batchRes[2] || !batchRes[3] || batchRes[4] {
			t.Fatalf("unexpected CanBatch results: %v, want [false false true true false]", batchRes)
		}
		if len(memoPerms[g.ID]) == 0 || len(memoPerms[g2.ID]) != 0 {
			t.Fatalf("EffectivePermissions = %+v", memoPerms)
		}
		if len(assignedScopes) != 1 || assignedScopes[0] != scope {
			t.Fatalf("AssignedScopes = %+v, want [%+v]", assignedScopes, scope)
		}
		memoRecords := rec.snapshot()
		if got := countQuery(memoRecords, "AccountSessionLive"); got != 1 {
			t.Fatalf("WithRequestMemo batch sequence ran AccountSessionLive %d times, want 1: %v", got, queryNames(memoRecords))
		}
		if got := countQuery(memoRecords, "UserMFAPolicy"); got != 1 {
			t.Fatalf("WithRequestMemo batch sequence ran UserMFAPolicy %d times, want 1: %v", got, queryNames(memoRecords))
		}
		if got := countQuery(memoRecords, "GroupUserAssignmentsForGroups"); got != 1 {
			t.Fatalf("WithRequestMemo batch sequence ran GroupUserAssignmentsForGroups %d times, want 1: %v", got, queryNames(memoRecords))
		}
		if got := countQuery(memoRecords, "GroupsOfUserPage"); got != 1 {
			t.Fatalf("AssignedScopes ran GroupsOfUserPage %d times, want 1: %v", got, queryNames(memoRecords))
		}

		// RequireAnyPermission across multiple scopes executes 1 GroupUserAssignmentsForGroups query.
		rec.reset()
		anyPassed := false
		verify.RequireAnyPermission(f.auth,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: f.write},
			verify.PermissionRequirement{Group: iam.GroupByID(g2.ID), Permission: f.read},
			verify.PermissionRequirement{Group: iam.GroupByID(g.ID), Permission: f.read},
		)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			anyPassed = true
		})).ServeHTTP(nil, makeReq())
		if !anyPassed {
			t.Fatal("RequireAnyPermission failed to admit valid member on third scope")
		}
		anyRecords := rec.snapshot()
		if got := countQuery(anyRecords, "GroupUserAssignmentsForGroups"); got != 1 {
			t.Fatalf("RequireAnyPermission across 3 scopes ran GroupUserAssignmentsForGroups %d times, want 1: %v", got, queryNames(anyRecords))
		}

		// Security invariant: revoking the session must still be observed live by
		// CheckCredential and standalone Client.Can on the retained credential/identity.
		claims, err := verifyToken(t, f.auth, tok.AccessToken)
		noError(t, err)
		noError(t, f.auth.Sessions().Revoke(t.Context(), iam.SystemIdentity(), u.ID, claims.SessionID))
		if err := v.(auth.CredentialChecker).CheckCredential(t.Context()); !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrRevoked) {
			t.Fatalf("CheckCredential survived revocation: %v", err)
		}
		if ok, err := f.auth.Can(t.Context(), v.Identity(), iam.GroupByID(g.ID), f.read); !errors.Is(err, iam.ErrSessionRevoked) || ok {
			t.Fatalf("standalone Client.Can survived revocation: ok=%v err=%v", ok, err)
		}
	})

	t.Run("AK-J58-C02_refresh_token_exchange_uses_collapsed_queries", func(t *testing.T) {
		f, rec := newRecordedFixture(t, authtest.WithConfig(func(c *authkit.Config) {
			c.TwoFactor = iam.TwoFactorOptional
		}))

		// 1. Regular user (no group roles): refresh should run <= 2 queries.
		regular := f.user(t)
		tok := f.signIn(t, regular)
		if tok.RefreshToken == nil {
			t.Fatal("sign-in omitted refresh token")
		}
		// Warm activity cache on a first refresh.
		firstResp := f.call(t, http.MethodPost, "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *tok.RefreshToken})
		firstResp.want(t, http.StatusOK, "")
		tok = tokensFrom(t, firstResp, regular.ID)

		rec.reset()
		secondResp := f.call(t, http.MethodPost, "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *tok.RefreshToken})
		secondResp.want(t, http.StatusOK, "")
		records := rec.snapshot()
		tok = tokensFrom(t, secondResp, regular.ID)

		if len(records) > 3 {
			t.Fatalf("regular user HTTP refresh executed %d queries, want <= 3 (2 in ExchangeRefreshToken + 1 user JSON): %v", len(records), queryNames(records))
		}
		if countQuery(records, "SessionByCurrentTokenHash") != 1 || countQuery(records, "SessionRotate") != 1 || countQuery(records, "TenantUserByID") != 1 {
			t.Fatalf("regular user HTTP refresh queries = %v, want [SessionByCurrentTokenHash SessionRotate TenantUserByID]", queryNames(records))
		}
		// Verify refreshed token preserves session & DPoP binding by using it against GET /me
		// (f.call attaches the fixture's DPoP proof, which must match cnf.jkt).
		f.call(t, http.MethodGet, "/me", tok.AccessToken, nil).want(t, http.StatusOK, "")

		// 2. Group member (non-MFA role): ExchangeRefreshToken runs 3 queries (+1 TenantUserByID for HTTP AuthResult.User).
		g, _, _ := f.ownedGroup(t)
		member := f.user(t)
		f.grant(t, g, member, f.reader)
		mTok := f.signIn(t, member)
		mFirst := f.call(t, http.MethodPost, "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *mTok.RefreshToken})
		mFirst.want(t, http.StatusOK, "")
		mTok = tokensFrom(t, mFirst, member.ID)

		rec.reset()
		mSecond := f.call(t, http.MethodPost, "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *mTok.RefreshToken})
		mSecond.want(t, http.StatusOK, "")
		mRecords := rec.snapshot()
		_ = tokensFrom(t, mSecond, member.ID)

		if len(mRecords) > 4 {
			t.Fatalf("group-member HTTP refresh executed %d queries, want <= 4 (3 in ExchangeRefreshToken + 1 user JSON): %v", len(mRecords), queryNames(mRecords))
		}
		if countQuery(mRecords, "SessionByCurrentTokenHash") != 1 || countQuery(mRecords, "UserGroupRoles") != 1 || countQuery(mRecords, "SessionRotate") != 1 || countQuery(mRecords, "TenantUserByID") != 1 {
			t.Fatalf("group-member HTTP refresh queries = %v, want [SessionByCurrentTokenHash UserGroupRoles SessionRotate TenantUserByID]", queryNames(mRecords))
		}
	})
}

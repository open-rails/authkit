package verify_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

type stubAuthority struct {
	known map[iam.Perm]bool
	cl    verify.Claims
	vErr  error
	canFn func(ctx context.Context, identity auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error)
}

func (s *stubAuthority) VerifyRequest(*http.Request) (verify.Claims, error) {
	return s.cl, s.vErr
}

func (s *stubAuthority) Can(ctx context.Context, identity auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
	if s.canFn == nil {
		return false, nil
	}
	return s.canFn(ctx, identity, ref, perm)
}

func (s *stubAuthority) KnownPermission(perm iam.Perm) bool { return s.known[perm] }

func (s *stubAuthority) CheckSession(context.Context, verify.Claims) error { return nil }

func (s *stubAuthority) CheckRecentSignIn(context.Context, verify.Claims) error { return nil }

func mustPerm(t *testing.T, s string) iam.Perm {
	t.Helper()
	p, err := iam.ParsePerm(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func nativeUserClaims() verify.Claims {
	return verify.Claims{
		Kind:      verify.TokenUser,
		Issuer:    "https://auth.example",
		UserID:    "user-1",
		SessionID: "sess-1",
	}
}

func decodeErr(t *testing.T, rec *httptest.ResponseRecorder) iam.ErrorEnvelope {
	t.Helper()
	var env iam.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return env
}

func TestRequireAnyPermissionPanics(t *testing.T) {
	p1 := mustPerm(t, "shop:orders:read")
	pUnknown := mustPerm(t, "shop:orders:unknown")
	a := &stubAuthority{known: map[iam.Perm]bool{p1: true}}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic, did not panic", name)
			}
		}()
		fn()
	}

	assertPanics("nil authority", func() {
		verify.RequireAnyPermission(nil, verify.PermissionRequirement{Group: iam.RootGroup(), Permission: p1})
	})
	assertPanics("empty requirements", func() {
		verify.RequireAnyPermission(a)
	})
	assertPanics("unknown permission", func() {
		verify.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: p1},
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pUnknown},
		)
	})
}

func TestRequireAnyPermissionBehavior(t *testing.T) {
	pRead := mustPerm(t, "shop:orders:read")
	pAdmin := mustPerm(t, "root:users:read")
	groupA := iam.GroupByID("group-a")
	groupB := iam.GroupByID("group-b")

	t.Run("succeeds on first match and short-circuits", func(t *testing.T) {
		var calls []iam.Perm
		a := &stubAuthority{
			known: map[iam.Perm]bool{pAdmin: true, pRead: true},
			cl:    nativeUserClaims(),
			canFn: func(_ context.Context, _ auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
				calls = append(calls, perm)
				return ref == iam.RootGroup() && perm == pAdmin, nil
			},
		}
		reqs := []verify.PermissionRequirement{
			{Group: iam.RootGroup(), Permission: pAdmin},
			{Group: groupA, Permission: pRead},
		}
		mw := verify.RequireAnyPermission(a, reqs...)
		// Mutating caller slice must not affect middleware.
		reqs[0] = verify.PermissionRequirement{Group: groupB, Permission: pRead}

		ran := false
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ran = true
			w.WriteHeader(http.StatusNoContent)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

		if !ran || rec.Code != http.StatusNoContent {
			t.Fatalf("ran=%v code=%d, want true / 204", ran, rec.Code)
		}
		if len(calls) != 1 || calls[0] != pAdmin {
			t.Fatalf("Can calls = %v, want [%v]", calls, pAdmin)
		}
	})

	t.Run("falls through to second requirement with context group", func(t *testing.T) {
		var seen []iam.GroupRef
		a := &stubAuthority{
			known: map[iam.Perm]bool{pAdmin: true, pRead: true},
			cl:    nativeUserClaims(),
			canFn: func(_ context.Context, _ auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error) {
				seen = append(seen, ref)
				return ref == groupA && perm == pRead, nil
			},
		}
		mw := verify.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
			verify.PermissionRequirement{Permission: pRead}, // uses WithGroup
		)
		ran := false
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ran = true
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		req = req.WithContext(verify.WithGroup(req.Context(), groupA))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if !ran || rec.Code != http.StatusOK {
			t.Fatalf("ran=%v code=%d, want true / 200", ran, rec.Code)
		}
		if len(seen) != 2 || seen[0] != iam.RootGroup() || seen[1] != groupA {
			t.Fatalf("seen groups = %v", seen)
		}
	})

	t.Run("missing context group fails closed with 500", func(t *testing.T) {
		a := &stubAuthority{
			known: map[iam.Perm]bool{pRead: true},
			cl:    nativeUserClaims(),
		}
		mw := verify.RequireAnyPermission(a, verify.PermissionRequirement{Permission: pRead})
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if env := decodeErr(t, rec); env.Error.Code != "internal_error" {
			t.Fatalf("code = %q, want internal_error", env.Error.Code)
		}
	})

	t.Run("returns 403 when no requirement matches", func(t *testing.T) {
		a := &stubAuthority{
			known: map[iam.Perm]bool{pAdmin: true, pRead: true},
			cl:    nativeUserClaims(),
			canFn: func(context.Context, auth.Identity, iam.GroupRef, iam.Perm) (bool, error) {
				return false, nil
			},
		}
		mw := verify.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
			verify.PermissionRequirement{Group: groupA, Permission: pRead},
		)
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if env := decodeErr(t, rec); env.Error.Code != "forbidden" {
			t.Fatalf("code = %q, want forbidden", env.Error.Code)
		}
	})

	t.Run("preserves operational DB error as 500", func(t *testing.T) {
		a := &stubAuthority{
			known: map[iam.Perm]bool{pAdmin: true, pRead: true},
			cl:    nativeUserClaims(),
			canFn: func(_ context.Context, _ auth.Identity, _ iam.GroupRef, perm iam.Perm) (bool, error) {
				if perm == pAdmin {
					return false, errors.New("postgres connection lost")
				}
				return true, nil
			},
		}
		mw := verify.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
			verify.PermissionRequirement{Group: groupA, Permission: pRead},
		)
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if env := decodeErr(t, rec); env.Error.Code != "internal_error" {
			t.Fatalf("code = %q, want internal_error", env.Error.Code)
		}
	})

	t.Run("preserves 4xx and session_revoked errors immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			err        error
			wantStatus int
			wantCode   string
		}{
			{"session_revoked", iam.ErrSessionRevoked, http.StatusUnauthorized, "session_revoked"},
			{"tenant_mismatch", iam.ErrTenantMismatch, http.StatusForbidden, "tenant_mismatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls := 0
				a := &stubAuthority{
					known: map[iam.Perm]bool{pAdmin: true, pRead: true},
					cl:    nativeUserClaims(),
					canFn: func(context.Context, auth.Identity, iam.GroupRef, iam.Perm) (bool, error) {
						calls++
						return false, tc.err
					},
				}
				mw := verify.RequireAnyPermission(a,
					verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
					verify.PermissionRequirement{Group: groupA, Permission: pRead},
				)
				rec := httptest.NewRecorder()
				mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Fatal("next handler should not run")
				})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

				if calls != 1 {
					t.Fatalf("Can calls = %d, want 1", calls)
				}
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
				}
				if env := decodeErr(t, rec); env.Error.Code != tc.wantCode {
					t.Fatalf("code = %q, want %q", env.Error.Code, tc.wantCode)
				}
			})
		}
	})

	t.Run("rejects unbound identity with 403", func(t *testing.T) {
		a := &stubAuthority{
			known: map[iam.Perm]bool{pRead: true},
			cl: verify.Claims{
				Kind:    verify.TokenUser,
				Issuer:  "https://foreign.example",
				Subject: "ext-1",
			},
		}
		mw := verify.RequireAnyPermission(a, verify.PermissionRequirement{Group: groupA, Permission: pRead})
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("uses BatchPermissionChecker in one call across multiple scopes", func(t *testing.T) {
		batchCalls := 0
		canCalls := 0
		var gotChecks []iam.PermissionCheck
		a := &stubBatchAuthority{
			stubAuthority: stubAuthority{
				known: map[iam.Perm]bool{pAdmin: true, pRead: true},
				cl:    nativeUserClaims(),
				canFn: func(context.Context, auth.Identity, iam.GroupRef, iam.Perm) (bool, error) {
					canCalls++
					return false, nil
				},
			},
			batchFn: func(_ context.Context, _ auth.Identity, checks []iam.PermissionCheck) ([]bool, error) {
				batchCalls++
				gotChecks = append([]iam.PermissionCheck(nil), checks...)
				res := make([]bool, len(checks))
				res[len(res)-1] = true
				return res, nil
			},
		}
		mw := verify.RequireAnyPermission(a,
			verify.PermissionRequirement{Group: iam.RootGroup(), Permission: pAdmin},
			verify.PermissionRequirement{Permission: pRead},
		)
		ran := false
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		req = req.WithContext(verify.WithGroup(req.Context(), groupA))
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ran = true
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(rec, req)

		if !ran || rec.Code != http.StatusNoContent {
			t.Fatalf("ran=%v code=%d, want true / 204", ran, rec.Code)
		}
		if batchCalls != 1 || canCalls != 0 {
			t.Fatalf("batchCalls=%d canCalls=%d, want 1/0", batchCalls, canCalls)
		}
		if len(gotChecks) != 2 || gotChecks[0].Group != iam.RootGroup() || gotChecks[1].Group != groupA {
			t.Fatalf("gotChecks = %+v", gotChecks)
		}
	})
}

type stubBatchAuthority struct {
	stubAuthority
	batchFn func(ctx context.Context, identity auth.Identity, checks []iam.PermissionCheck) ([]bool, error)
}

func (s *stubBatchAuthority) CanBatch(ctx context.Context, identity auth.Identity, checks []iam.PermissionCheck) ([]bool, error) {
	return s.batchFn(ctx, identity, checks)
}

type stubVerified struct{ id auth.Identity }

func (v stubVerified) Identity() auth.Identity { return v.id }

type stubAuthFunc func(*http.Request) (auth.Verified, error)

func (f stubAuthFunc) Authenticate(r *http.Request) (auth.Verified, error) { return f(r) }

type stubTenantAuthority struct {
	authFn    func(*http.Request) (auth.Verified, error)
	resolveFn func(context.Context, auth.Verified) (iam.TenantActor, error)
	authCalls int
	resCalls  int
}

func (s *stubTenantAuthority) Authenticator() auth.Authenticator {
	if s.authFn == nil {
		return nil
	}
	return stubAuthFunc(func(r *http.Request) (auth.Verified, error) {
		s.authCalls++
		return s.authFn(r)
	})
}

func (s *stubTenantAuthority) ResolveTenantActor(ctx context.Context, verified auth.Verified) (iam.TenantActor, error) {
	s.resCalls++
	return s.resolveFn(ctx, verified)
}

func TestRequireTenantMemberPanics(t *testing.T) {
	tid := iam.NewTenantID()
	a := &stubTenantAuthority{}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic, did not panic", name)
			}
		}()
		fn()
	}

	assertPanics("nil authority", func() { verify.RequireTenantMember(nil, tid) })
	assertPanics("zero tenant", func() { verify.RequireTenantMember(a, iam.TenantID{}) })
}

func TestRequireTenantMemberBehavior(t *testing.T) {
	tenantA := iam.NewTenantID()
	tenantB := iam.NewTenantID()

	t.Run("resolves actor, enforces tenant, and memoizes across stacked middleware", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Issuer: "https://auth.example", Subject: "acct-1", SubjectKind: auth.SubjectUser}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}, nil
			},
		}
		mw1 := verify.RequireTenantMember(a, tenantA)
		mw2 := verify.RequireTenantMember(a, tenantA)

		var gotActor iam.TenantActor
		var ok bool
		h := mw1(mw2(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotActor, ok = verify.TenantActorFromContext(r.Context())
			w.WriteHeader(http.StatusNoContent)
		})))

		req := httptest.NewRequest(http.MethodGet, "/profile", nil)
		req.Header.Set("Authorization", "Bearer tok-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
		}
		if !ok || gotActor != (iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}) {
			t.Fatalf("TenantActorFromContext = (%+v, %v)", gotActor, ok)
		}
		if a.authCalls != 1 || a.resCalls != 1 {
			t.Fatalf("expected memoized single call, got authCalls=%d resCalls=%d", a.authCalls, a.resCalls)
		}
	})

	t.Run("stacked middleware with different target tenant still enforces mismatch", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Subject: "acct-1"}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}, nil
			},
		}
		h := verify.RequireTenantMember(a, tenantA)(verify.RequireTenantMember(a, tenantB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})))
		req := httptest.NewRequest(http.MethodGet, "/other", nil)
		req.Header.Set("Authorization", "Bearer tok-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if env := decodeErr(t, rec); env.Error.Code != "tenant_mismatch" {
			t.Fatalf("code = %q, want tenant_mismatch", env.Error.Code)
		}
		if a.authCalls != 1 || a.resCalls != 1 {
			t.Fatalf("expected memoized reuse before mismatch refusal, got authCalls=%d resCalls=%d", a.authCalls, a.resCalls)
		}
	})

	t.Run("mismatched tenant returns 403 tenant_mismatch", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Subject: "acct-1"}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantB}, nil
			},
		}
		rec := httptest.NewRecorder()
		verify.RequireTenantMember(a, tenantA)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler should not run")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/profile", nil))

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if env := decodeErr(t, rec); env.Error.Code != "tenant_mismatch" {
			t.Fatalf("code = %q, want tenant_mismatch", env.Error.Code)
		}
	})

	t.Run("translates auth and resolution errors via auth.Refuse and iam.ErrorResponse", func(t *testing.T) {
		cases := []struct {
			name        string
			authHeader  string
			authErr     error
			resolveErr  error
			wantStatus  int
			wantCode    string
			wantWWWAuth string
			wantNonce   string
		}{
			{
				name:        "missing credential",
				authErr:     auth.ErrUnauthenticated,
				wantStatus:  http.StatusUnauthorized,
				wantCode:    "unauthenticated",
				wantWWWAuth: "Bearer",
			},
			{
				name:        "revoked session",
				authHeader:  "Bearer expired-tok",
				authErr:     errors.Join(auth.ErrUnauthenticated, auth.ErrRevoked, iam.ErrSessionRevoked),
				wantStatus:  http.StatusUnauthorized,
				wantCode:    "session_revoked",
				wantWWWAuth: `Bearer error="invalid_token"`,
			},
			{
				name:        "expired token during resolve",
				authHeader:  "DPoP tok",
				resolveErr:  errors.Join(auth.ErrUnauthenticated, auth.ErrExpired, iam.ErrTokenExpired),
				wantStatus:  http.StatusUnauthorized,
				wantCode:    "token_expired",
				wantWWWAuth: `DPoP error="invalid_token"`,
			},
			{
				name:       "DPoP nonce challenge headers preserved",
				authHeader: "DPoP tok",
				authErr: &auth.Challenge{
					Err: errors.Join(auth.ErrUnauthenticated, auth.ErrSenderProofRequired),
					Header: http.Header{
						"WWW-Authenticate": {`DPoP error="use_dpop_nonce"`},
						"DPoP-Nonce":       {"nonce-123"},
					},
				},
				wantStatus:  http.StatusUnauthorized,
				wantCode:    "sender_proof_required",
				wantWWWAuth: `DPoP error="use_dpop_nonce"`,
				wantNonce:   "nonce-123",
			},
			{
				name:       "forbidden credential",
				authHeader: "Bearer api-key",
				resolveErr: auth.ErrForbidden,
				wantStatus: http.StatusForbidden,
				wantCode:   "forbidden",
			},
			{
				name:       "operational DB failure maps to 503",
				authHeader: "Bearer tok",
				resolveErr: errors.New("connection refused"),
				wantStatus: http.StatusServiceUnavailable,
				wantCode:   "server_busy",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				a := &stubTenantAuthority{
					authFn: func(*http.Request) (auth.Verified, error) {
						if tc.authErr != nil {
							return nil, tc.authErr
						}
						return stubVerified{id: auth.Identity{Subject: "acct-1"}}, nil
					},
					resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
						return iam.TenantActor{}, tc.resolveErr
					},
				}
				req := httptest.NewRequest(http.MethodGet, "/profile", nil)
				if tc.authHeader != "" {
					req.Header.Set("Authorization", tc.authHeader)
				}
				rec := httptest.NewRecorder()
				verify.RequireTenantMember(a, tenantA)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Fatal("next handler should not run")
				})).ServeHTTP(rec, req)

				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
				}
				if env := decodeErr(t, rec); env.Error.Code != tc.wantCode {
					t.Fatalf("code = %q, want %q", env.Error.Code, tc.wantCode)
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != tc.wantWWWAuth {
					t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.wantWWWAuth)
				}
				if got := rec.Header().Get("DPoP-Nonce"); got != tc.wantNonce {
					t.Fatalf("DPoP-Nonce = %q, want %q", got, tc.wantNonce)
				}
			})
		}
	})
}

func TestWithRequestMemo(t *testing.T) {
	t.Run("installs a memo and reuses an existing one", func(t *testing.T) {
		var sawCtx context.Context
		inner := verify.WithRequestMemo(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawCtx = r.Context()
			w.WriteHeader(http.StatusNoContent)
		}))
		outer := verify.WithRequestMemo(inner)

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		rec := httptest.NewRecorder()
		outer.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if sawCtx == nil || sawCtx == req.Context() {
			t.Fatal("WithRequestMemo did not attach a memo to request context")
		}
	})

	t.Run("Optional attaches a memo even without Authorization header", func(t *testing.T) {
		a := &stubAuthority{cl: nativeUserClaims()}
		var sawCtx context.Context
		h := verify.Optional(a)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawCtx = r.Context()
			w.WriteHeader(http.StatusNoContent)
		}))
		req := httptest.NewRequest(http.MethodGet, "/public", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if sawCtx == nil || sawCtx == req.Context() {
			t.Fatal("Optional did not attach a request memo for anonymous requests")
		}
	})
}

func TestResolveTenantMember(t *testing.T) {
	tenantA := iam.NewTenantID()
	tenantB := iam.NewTenantID()

	t.Run("direct call authenticates and enforces tenant", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Issuer: "https://auth.example", Subject: "acct-1", SubjectKind: auth.SubjectUser}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}, nil
			},
		}
		req := httptest.NewRequest(http.MethodGet, "/profile", nil)
		req.Header.Set("Authorization", "Bearer tok-1")

		actor, err := verify.ResolveTenantMember(req.Context(), req, a, tenantA)
		if err != nil {
			t.Fatalf("ResolveTenantMember error: %v", err)
		}
		if actor != (iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}) {
			t.Fatalf("actor = %+v", actor)
		}
		if a.authCalls != 1 || a.resCalls != 1 {
			t.Fatalf("authCalls=%d resCalls=%d, want 1/1", a.authCalls, a.resCalls)
		}
	})

	t.Run("reuses memoized actor behind RequireTenantMember", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Subject: "acct-1"}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}, nil
			},
		}
		var resolved iam.TenantActor
		var resolveErr error
		h := verify.RequireTenantMember(a, tenantA)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resolved, resolveErr = verify.ResolveTenantMember(r.Context(), r, a, tenantA)
			w.WriteHeader(http.StatusNoContent)
		}))
		req := httptest.NewRequest(http.MethodGet, "/profile", nil)
		req.Header.Set("Authorization", "Bearer tok-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent || resolveErr != nil {
			t.Fatalf("code=%d err=%v", rec.Code, resolveErr)
		}
		if resolved != (iam.TenantActor{AccountID: "acct-1", TenantID: tenantA}) {
			t.Fatalf("resolved = %+v", resolved)
		}
		if a.authCalls != 1 || a.resCalls != 1 {
			t.Fatalf("expected cached reuse, got authCalls=%d resCalls=%d", a.authCalls, a.resCalls)
		}
	})

	t.Run("enforces tenant mismatch and validates nil inputs", func(t *testing.T) {
		a := &stubTenantAuthority{
			authFn: func(*http.Request) (auth.Verified, error) {
				return stubVerified{id: auth.Identity{Subject: "acct-1"}}, nil
			},
			resolveFn: func(context.Context, auth.Verified) (iam.TenantActor, error) {
				return iam.TenantActor{AccountID: "acct-1", TenantID: tenantB}, nil
			},
		}
		req := httptest.NewRequest(http.MethodGet, "/profile", nil)

		if _, err := verify.ResolveTenantMember(req.Context(), req, a, tenantA); !errors.Is(err, iam.ErrTenantMismatch) || !errors.Is(err, auth.ErrForbidden) {
			t.Fatalf("mismatch err = %v, want ErrForbidden+ErrTenantMismatch", err)
		}
		if _, err := verify.ResolveTenantMember(req.Context(), req, nil, tenantA); !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("nil authority err = %v, want ErrUnavailable", err)
		}
		if _, err := verify.ResolveTenantMember(req.Context(), nil, a, tenantA); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("nil request err = %v, want ErrUnauthenticated", err)
		}
		if _, err := verify.ResolveTenantMember(req.Context(), req, a, iam.TenantID{}); !errors.Is(err, iam.ErrTenantMismatch) {
			t.Fatalf("zero tenant err = %v, want ErrTenantMismatch", err)
		}
	})
}

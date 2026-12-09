package critical_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
	"github.com/redis/go-redis/v9"
)

const proofOrigin = "https://resource.example"

func proofFixture(t *testing.T, rdb redis.UniversalClient) (*fixture, *authtest.DPoPKey, authtest.User, iam.TokenSet) {
	t.Helper()
	return proofFixtureWith(t, func(d *authkit.Deps) { d.Redis = rdb })
}
func proofFixtureWith(t *testing.T, deps func(*authkit.Deps)) (*fixture, *authtest.DPoPKey, authtest.User, iam.TokenSet) {
	t.Helper()
	f := newFixture(t, authtest.WithDeps(deps))
	key := newFixtureKey(t)
	u := f.user(t)
	headers := http.Header{"DPoP": {key.Proof(t, "POST", authtest.Issuer+f.auth.APIBase()+"/password/login", "", "")}}
	r, err := f.requestHeaders(t.Context(), "POST", "/password/login", "", map[string]string{"identifier": u.Email, "password": u.Password}, headers)
	noError(t, err)
	tokens := tokensFrom(t, r, u.ID)
	// Native TokenSet retains its historical token_type label; sender
	// binding is the cryptographically protected cnf.jkt that the shipped
	// browser client also uses to select DPoP.
	_, claims := jwtParts(t, tokens.AccessToken)
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok || cnf["jkt"] != key.Thumbprint() {
		t.Fatal("required sender-bound login did not bind the real client key")
	}
	return f, key, u, tokens
}
func proofServer(t *testing.T, f *fixture, opts []verify.VerifierOption, handler http.Handler) (*authkit.Verifier, *httptest.Server) {
	t.Helper()
	v, err := f.auth.NewVerifier([]string{authtest.Issuer}, append([]verify.VerifierOption{verify.WithPublicURL(proofOrigin)}, opts...)...)
	noError(t, err)
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}
	s := httptest.NewServer(verify.RequireSession(v)(handler))
	t.Cleanup(s.Close)
	return v, s
}
func sendProof(ctx context.Context, server, method, path, token, proof, host string) (response, error) {
	r, err := http.NewRequestWithContext(ctx, method, server+path, nil)
	if err != nil {
		return response{}, err
	}
	if host != "" {
		r.Host = host
	}
	r.Header.Set("Authorization", "DPoP "+token)
	if proof != "" {
		r.Header.Set("DPoP", proof)
	}
	c := &http.Client{Timeout: 5 * time.Second}
	res, err := c.Do(r)
	if err != nil {
		return response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return response{status: res.StatusCode, header: res.Header, body: body}, err
}
func proofCall(t *testing.T, s *httptest.Server, method, path, token, proof, host string) response {
	t.Helper()
	r, err := sendProof(t.Context(), s.URL, method, path, token, proof, host)
	noError(t, err)
	return r
}
func realRedis(t *testing.T) *redis.Client {
	t.Helper()
	value := os.Getenv("AUTHKIT_TEST_REDIS_URL")
	if value == "" {
		t.Fatal("critical cross-replica cases require AUTHKIT_TEST_REDIS_URL")
	}
	opts, err := redis.ParseURL(value)
	noError(t, err)
	opts.MaxRetries = -1
	opts.DialTimeout = time.Second
	opts.ReadTimeout = time.Second
	opts.WriteTimeout = time.Second
	c := redis.NewClient(opts)
	t.Cleanup(func() { _ = c.Close() })
	noError(t, c.Ping(t.Context()).Err())
	return c
}

// replayTable is a host's verify.ReplayStore on PostgreSQL: insert-if-absent,
// an expired key claimed again.
type replayTable struct {
	pool  *pgxpool.Pool
	table string
}

func (s replayTable) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, "INSERT INTO "+s.table+" AS t (key, expires_at) VALUES ($1, now() + $2 * interval '1 microsecond') "+
		"ON CONFLICT (key) DO UPDATE SET expires_at = EXCLUDED.expires_at WHERE t.expires_at <= now()", key, ttl.Microseconds())
	return tag.RowsAffected() == 1, err
}

func postgresReplays(t *testing.T) replayTable {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
	noError(t, err)
	t.Cleanup(pool.Close)
	schema := pgx.Identifier{"critical_replays_" + strings.ReplaceAll(iam.NewTenantID().String(), "-", "")}.Sanitize()
	_, err = pool.Exec(t.Context(), "CREATE SCHEMA "+schema+"; CREATE TABLE "+schema+".spent (key text PRIMARY KEY, expires_at timestamptz NOT NULL)")
	noError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	return replayTable{pool: pool, table: schema + ".spent"}
}

// Serial: its replicas share Redis, whose keys every fixture's issuer
// prefixes alike.
func TestCriticalSenderProofs(t *testing.T) {
	t.Run("AK-J14-C01_bound_token_requires_proof_and_server_nonce", func(t *testing.T) {
		f, key, _, tokens := proofFixture(t, nil)
		_, s := proofServer(t, f, []verify.VerifierOption{verify.WithDPoPNonce(bytes.Repeat([]byte{7}, 32))}, nil)
		missing := proofCall(t, s, "GET", "/protected", tokens.AccessToken, "", "")
		if missing.status != http.StatusUnauthorized {
			t.Fatal("sender-bound token worked without proof")
		}
		proof := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		r := proofCall(t, s, "GET", "/protected", tokens.AccessToken, proof, "")
		if r.status != http.StatusUnauthorized || r.header.Get("DPoP-Nonce") == "" || !strings.Contains(r.header.Get("WWW-Authenticate"), "use_dpop_nonce") {
			t.Fatalf("missing nonce challenge: %d %s", r.status, r.body)
		}
		valid := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, r.header.Get("DPoP-Nonce"))
		proofCall(t, s, "GET", "/protected", tokens.AccessToken, valid, "").want(t, http.StatusNoContent, "")
	})
	t.Run("AK-J14-C02_key_method_URI_and_access_hash_are_bound", func(t *testing.T) {
		f, key, _, tokens := proofFixture(t, nil)
		_, s := proofServer(t, f, nil, nil)
		wrong := authtest.NewDPoPKey(t)
		for _, tc := range []struct {
			name  string
			proof string
		}{{"key", wrong.Proof(t, "POST", proofOrigin+"/protected", tokens.AccessToken, "")}, {"method", key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")}, {"URI", key.Proof(t, "POST", proofOrigin+"/elsewhere", tokens.AccessToken, "")}, {"access-hash", key.Proof(t, "POST", proofOrigin+"/protected", "another-access-token", "")}} {
			t.Run(tc.name, func(t *testing.T) {
				r := proofCall(t, s, "POST", "/protected", tokens.AccessToken, tc.proof, "")
				if r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), "invalid_dpop_proof") {
					t.Fatalf("sender mismatch accepted or wrong challenge: %d %s", r.status, r.body)
				}
			})
		}
		proofCall(t, s, "POST", "/protected", tokens.AccessToken, key.Proof(t, "POST", proofOrigin+"/protected", tokens.AccessToken, ""), "").want(t, http.StatusNoContent, "")
	})
	t.Run("AK-J14-C03_shared_redis_consumes_one_proof_across_replicas", func(t *testing.T) {
		rdb := realRedis(t)
		f, key, _, tokens := proofFixture(t, rdb)
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		proof := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		servers := []string{a.URL, b.URL}
		answers := make([]response, 2)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range servers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				answers[i], errs[i] = sendProof(t.Context(), servers[i], "GET", "/protected", tokens.AccessToken, proof, "")
			}()
		}
		close(start)
		wg.Wait()
		accepted := 0
		for i, r := range answers {
			noError(t, errs[i])
			if r.status == http.StatusNoContent {
				accepted++
			} else if r.status != http.StatusUnauthorized {
				t.Fatalf("unexpected replay response%d", r.status)
			}
		}
		if accepted != 1 {
			t.Fatalf("same proof authorized%d replicas", accepted)
		}
	})
	t.Run("AK-J14-C08_a_proof_URI_matches_its_request_under_RFC_3986_normalization", func(t *testing.T) {
		f, key, _, tokens := proofFixture(t, nil)
		_, s := proofServer(t, f, nil, nil)
		// RFC 9449 §4.3 with RFC 3986 §6.2.2: an escaped unreserved character,
		// hex case and dot segments name the same URI however a client or a
		// framework spells them.
		for _, tc := range []struct{ name, request, proof string }{
			{"escaped-unreserved-in-request", "/pr%6Ftected", "/protected"},
			{"escaped-unreserved-in-proof", "/protected", "/pr%6ftected"},
			{"dot-segments", "/protected", "/elsewhere/../protected"},
			{"hex-case", "/a%2fb", "/a%2Fb"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proofCall(t, s, "GET", tc.request, tokens.AccessToken, key.Proof(t, "GET", proofOrigin+tc.proof, tokens.AccessToken, ""), "").want(t, http.StatusNoContent, "")
			})
		}
		// A reserved character's escape is not its character: /a%2Fb is not /a/b.
		r := proofCall(t, s, "GET", "/a/b", tokens.AccessToken, key.Proof(t, "GET", proofOrigin+"/a%2Fb", tokens.AccessToken, ""), "")
		if r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), "invalid_dpop_proof") {
			t.Fatalf("a proof for another path was accepted: %d %s", r.status, r.body)
		}
	})
	t.Run("AK-J14-C07_host_replay_store_consumes_one_proof_across_replicas_without_redis", func(t *testing.T) {
		store := postgresReplays(t)
		f, key, _, tokens := proofFixtureWith(t, func(d *authkit.Deps) { d.Replays = store })
		// Without Redis each verifier would keep its own memory, as separate processes do.
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		proof := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		servers := []string{a.URL, b.URL}
		answers := make([]response, 2)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range servers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				answers[i], errs[i] = sendProof(t.Context(), servers[i], "GET", "/protected", tokens.AccessToken, proof, "")
			}()
		}
		close(start)
		wg.Wait()
		accepted := 0
		for i, r := range answers {
			noError(t, errs[i])
			if r.status == http.StatusNoContent {
				accepted++
			} else if r.status != http.StatusUnauthorized {
				t.Fatalf("unexpected replay response %d", r.status)
			}
		}
		if accepted != 1 {
			t.Fatalf("same proof authorized %d replicas", accepted)
		}
		if r := proofCall(t, b, "GET", "/protected", tokens.AccessToken, proof, ""); r.status != http.StatusUnauthorized {
			t.Fatal("a proof spent in the host's store was accepted again")
		}
		var spent int
		noError(t, store.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+store.table).Scan(&spent))
		if spent == 0 {
			t.Fatal("the proof was not spent in the host's store")
		}
	})
	t.Run("AK-J14-C04_nonce_retry_has_one_authorized_mutation", func(t *testing.T) {
		f, key, u, tokens := proofFixture(t, nil)
		var calls atomic.Int32
		var v *authkit.Verifier
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := verify.VerifiedIdentity(r.Context(), v)
			if !ok {
				http.Error(w, "missing verified identity", 500)
				return
			}
			language := "en"
			if _, err := f.auth.Users().Update(r.Context(), identity, u.ID, iam.UserUpdate{PreferredLanguage: &language}); err != nil {
				iam.WriteError(w, err)
				return
			}
			calls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		})
		var s *httptest.Server
		v, s = proofServer(t, f, []verify.VerifierOption{verify.WithDPoPNonce(bytes.Repeat([]byte{9}, 32))}, h)
		r := proofCall(t, s, "POST", "/mutate", tokens.AccessToken, key.Proof(t, "POST", proofOrigin+"/mutate", tokens.AccessToken, ""), "")
		if r.status != http.StatusUnauthorized || calls.Load() != 0 {
			t.Fatal("nonce challenge executed the mutation")
		}
		before, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if before.PreferredLanguage != nil {
			t.Fatal("failed proof changed state")
		}
		proof := key.Proof(t, "POST", proofOrigin+"/mutate", tokens.AccessToken, r.header.Get("DPoP-Nonce"))
		proofCall(t, s, "POST", "/mutate", tokens.AccessToken, proof, "").want(t, http.StatusNoContent, "")
		if repeated := proofCall(t, s, "POST", "/mutate", tokens.AccessToken, proof, ""); repeated.status != http.StatusUnauthorized {
			t.Fatal("replayed proof authorized a second mutation")
		}
		after, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if calls.Load() != 1 || after.PreferredLanguage == nil || *after.PreferredLanguage != "en" {
			t.Fatal("nonce retry did not commit exactly its one accepted change")
		}
	})
	t.Run("AK-J14-C05_only_declared_public_hosts_change_the_signed_URL", func(t *testing.T) {
		f, key, _, tokens := proofFixture(t, nil)
		_, s := proofServer(t, f, []verify.VerifierOption{verify.WithPublicHosts(func(_ context.Context, host string) (bool, error) { return host == "tenant.example", nil })}, nil)
		proofCall(t, s, "GET", "/protected", tokens.AccessToken, key.Proof(t, "GET", "https://tenant.example/protected", tokens.AccessToken, ""), "tenant.example").want(t, http.StatusNoContent, "")
		r := proofCall(t, s, "GET", "/protected", tokens.AccessToken, key.Proof(t, "GET", "https://attacker.example/protected", tokens.AccessToken, ""), "attacker.example")
		if r.status != http.StatusUnauthorized {
			t.Fatal("arbitrary Host became a trusted proof target")
		}
	})
	t.Run("AK-J14-C14_a_replay_claim_whose_redis_reply_is_late_is_retried_and_the_proof_spent_once", func(t *testing.T) {
		value := os.Getenv("AUTHKIT_TEST_REDIS_URL")
		if value == "" {
			t.Fatal("Redis fixture required")
		}
		u, err := url.Parse(value)
		noError(t, err)
		// Past the 250 ms an attempt waits; Redis has run the claim by then.
		link := newLateLink(t, u.Host, []byte("authkit:spent:"), 600*time.Millisecond)
		u.Host = link.listener.Addr().String()
		opts, err := redis.ParseURL(u.String())
		noError(t, err)
		opts.MaxRetries = -1
		opts.DialTimeout = time.Second
		opts.ReadTimeout = 2 * time.Second
		opts.WriteTimeout = time.Second
		rdb := redis.NewClient(opts)
		t.Cleanup(func() { _ = rdb.Close() })
		noError(t, rdb.Ping(t.Context()).Err())
		f, key, _, tokens := proofFixture(t, rdb)
		_, s := proofServer(t, f, nil, nil)
		link.armed.Store(true)
		proof := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		r := proofCall(t, s, "GET", "/protected", tokens.AccessToken, proof, "")
		if link.held.Load() != 1 {
			t.Fatal("no claim's reply was held")
		}
		// The retry finds the first attempt's own spend: accepted once, never
		// refused as unavailable or as its own replay.
		r.want(t, http.StatusNoContent, "")
		if again := proofCall(t, s, "GET", "/protected", tokens.AccessToken, proof, ""); again.status != http.StatusUnauthorized {
			t.Fatalf("a spent proof answered %d", again.status)
		}
		// One late reply takes no replica's Redis out of service.
		fresh := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		proofCall(t, s, "GET", "/protected", tokens.AccessToken, fresh, "").want(t, http.StatusNoContent, "")
	})
	t.Run("AK-J14-C06_redis_outage_refuses_proofs_on_every_replica", func(t *testing.T) {
		value := os.Getenv("AUTHKIT_TEST_REDIS_URL")
		if value == "" {
			t.Fatal("Redis fixture required")
		}
		u, err := url.Parse(value)
		noError(t, err)
		link := newDatabaseLink(t, u.Host)
		u.Host = link.listener.Addr().String()
		opts, err := redis.ParseURL(u.String())
		noError(t, err)
		opts.MaxRetries = -1
		opts.DialTimeout = time.Second
		opts.ReadTimeout = time.Second
		opts.WriteTimeout = time.Second
		rdb := redis.NewClient(opts)
		t.Cleanup(func() { _ = rdb.Close() })
		noError(t, rdb.Ping(t.Context()).Err())
		f, key, _, tokens := proofFixture(t, rdb)
		_, a := proofServer(t, f, nil, nil)
		_, b := proofServer(t, f, nil, nil)
		link.cut()
		// A spend another replica cannot see is no spend: both refuse, so the
		// proof cannot be replayed across replicas while Redis is down.
		proof := key.Proof(t, "GET", proofOrigin+"/protected", tokens.AccessToken, "")
		for name, s := range map[string]*httptest.Server{"a": a, "b": b} {
			if r := proofCall(t, s, "GET", "/protected", tokens.AccessToken, proof, ""); r.status < 500 {
				t.Fatalf("replica %s answered %d to a proof it could not spend", name, r.status)
			}
		}
	})
}

package dpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/open-rails/authkit/internal/jwa"
)

type testKey struct {
	priv       *ecdsa.PrivateKey
	x, y       string
	thumbprint string
}

func newTestKey(t *testing.T) *testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xb, yb := make([]byte, 32), make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	x := base64.RawURLEncoding.EncodeToString(xb)
	y := base64.RawURLEncoding.EncodeToString(yb)
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return &testKey{
		priv:       priv,
		x:          x,
		y:          y,
		thumbprint: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func (k *testKey) proof(t *testing.T, method, rawURL, token, nonce, jti string) string {
	t.Helper()
	if jti == "" {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		jti = base64.RawURLEncoding.EncodeToString(raw[:])
	}
	hdr, err := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]string{"kty": "EC", "crv": "P-256", "x": k.x, "y": k.y},
	})
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"jti": jti,
		"htm": method,
		"htu": rawURL,
		"iat": time.Now().Unix(),
	}
	if token != "" {
		ath := sha256.Sum256([]byte(token))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(ath[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	alg, ok := jwa.Lookup("ES256")
	if !ok {
		t.Fatal("ES256 missing")
	}
	sig, err := alg.Sign(k.priv, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// fakeRedisHook serves GET/SET in memory through a real go-redis Client,
// honoring context cancellation without needing an external Redis server.
type fakeRedisHook struct {
	mu       sync.Mutex
	kv       map[string]string
	beforeOp func(ctx context.Context, name string)
	getCount atomic.Int32
	setCount atomic.Int32
}

func newFakeRedis(t *testing.T) (*redis.Client, *fakeRedisHook) {
	t.Helper()
	hook := &fakeRedisHook{kv: map[string]string{}}
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0", MaxRetries: -1})
	c.AddHook(hook)
	t.Cleanup(func() { _ = c.Close() })
	return c, hook
}

func (h *fakeRedisHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *fakeRedisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *fakeRedisHook) ProcessHook(_ redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if h.beforeOp != nil {
			h.beforeOp(ctx, cmd.Name())
		}
		if err := ctx.Err(); err != nil {
			cmd.SetErr(err)
			return err
		}
		args := cmd.Args()
		switch cmd.Name() {
		case "set":
			h.setCount.Add(1)
			key := args[1].(string)
			val := strconv.FormatInt(args[2].(int64), 10)
			h.mu.Lock()
			h.kv[key] = val
			h.mu.Unlock()
			if sc, ok := cmd.(*redis.StatusCmd); ok {
				sc.SetVal("OK")
			}
			return nil
		case "get":
			h.getCount.Add(1)
			key := args[1].(string)
			h.mu.Lock()
			val, exists := h.kv[key]
			h.mu.Unlock()
			if !exists {
				cmd.SetErr(redis.Nil)
				return redis.Nil
			}
			if sc, ok := cmd.(*redis.StringCmd); ok {
				sc.SetVal(val)
			}
			return nil
		default:
			err := errors.New("unsupported command: " + cmd.Name())
			cmd.SetErr(err)
			return err
		}
	}
}

func TestStoredNoncesAbortedLookupPreservesLastAndAvoidsLocalFallback(t *testing.T) {
	rdb, hook := newFakeRedis(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	nonces := NewStoredNonces(rdb, log)

	n1 := nonces.Issue(t.Context())
	if len(n1) != 22 {
		t.Fatalf("expected 22-char stored nonce, got %q", n1)
	}
	if got := hook.setCount.Load(); got != 1 {
		t.Fatalf("expected 1 Redis SET, got %d", got)
	}

	// Simulate an aborted browser request canceling ctx mid-GET.
	abortedCtx, cancel := context.WithCancel(t.Context())
	hook.beforeOp = func(_ context.Context, name string) {
		if name == "get" {
			cancel()
		}
	}
	if _, ok := nonces.Issued(abortedCtx, n1); ok {
		t.Fatal("expected canceled Issued lookup to report false")
	}
	hook.beforeOp = nil

	// The aborted lookup must NOT have cleared n.last or triggered a new Redis SET.
	if got := nonces.Issue(t.Context()); got != n1 {
		t.Fatalf("aborted lookup evicted cached nonce: got %q, want %q", got, n1)
	}
	if got := hook.setCount.Load(); got != 1 {
		t.Fatalf("aborted lookup caused extra Redis SET: got %d, want 1", got)
	}

	// A canceled Issue when rotation is due must NOT fall back to a process-local nonce.
	nonces.mu.Lock()
	nonces.last = storedNonce{}
	nonces.mu.Unlock()
	if got := nonces.Issue(abortedCtx); got != "" {
		t.Fatalf("canceled Issue fell back to local nonce %q, want empty", got)
	}
	if _, ok := local.issued(n1, time.Now()); ok {
		t.Fatal("Redis nonce leaked into local store")
	}

	// Immediately afterward, a live request with n1 still verifies against Redis.
	if _, ok := nonces.Issued(t.Context(), n1); !ok {
		t.Fatal("live request after aborted lookup rejected valid Redis nonce")
	}

	// Control: when Redis genuinely reports redis.Nil on a live ctx, n.last IS evicted.
	n2 := nonces.Issue(t.Context())
	hook.mu.Lock()
	delete(hook.kv, noncePrefix+n2)
	hook.mu.Unlock()
	if _, ok := nonces.Issued(t.Context(), n2); ok {
		t.Fatal("expired Redis nonce was still accepted")
	}
	if n3 := nonces.Issue(t.Context()); n3 == n2 || len(n3) != 22 {
		t.Fatalf("expected fresh nonce after redis.Nil eviction, got %q (old %q)", n3, n2)
	}
}

func TestVerifyAbortedRequestFollowedByRetry(t *testing.T) {
	const (
		target = "https://api.example.com/v1/merchant/psps"
		token  = "access-token-value"
	)
	rdb, hook := newFakeRedis(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	nonces := NewStoredNonces(rdb, log)
	replays := NewReplays(nil, nil, log)
	key := newTestKey(t)

	n1 := nonces.Issue(t.Context())

	// 1) Aborted request: context cancels while Issued checks Redis.
	abortedCtx, cancel := context.WithCancel(t.Context())
	hook.beforeOp = func(_ context.Context, name string) {
		if name == "get" {
			cancel()
		}
	}
	p1 := key.proof(t, http.MethodGet, target, token, n1, "")
	req1 := httptest.NewRequest(http.MethodGet, target, nil).WithContext(abortedCtx)
	req1.Header.Set("DPoP", p1)
	_, err := Verify(req1, Check{
		URL:          target,
		AccessToken:  token,
		Thumbprint:   key.thumbprint,
		Replay:       replays.Claim,
		Nonces:       nonces,
		RequireNonce: true,
	})
	hook.beforeOp = nil
	if !errors.Is(err, ErrReplayUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("aborted Verify err = %v, want ErrReplayUnavailable wrapping context.Canceled", err)
	}
	var challenge *NonceChallenge
	if errors.As(err, &challenge) {
		t.Fatalf("aborted Verify returned unexpected NonceChallenge: %+v", challenge)
	}

	// 2) Already-aborted request with no nonce check must NOT spend its jti in memory.
	pCanceled := key.proof(t, http.MethodGet, target, token, "", "")
	reqCanceled := httptest.NewRequest(http.MethodGet, target, nil).WithContext(abortedCtx)
	reqCanceled.Header.Set("DPoP", pCanceled)
	_, err = Verify(reqCanceled, Check{
		URL:         target,
		AccessToken: token,
		Thumbprint:  key.thumbprint,
		Replay:      replays.Claim,
	})
	if !errors.Is(err, ErrReplayUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Verify without nonce err = %v, want ErrReplayUnavailable wrapping context.Canceled", err)
	}
	// Same proof succeeds on a live context because the canceled call did not spend it.
	reqLiveSame := httptest.NewRequest(http.MethodGet, target, nil)
	reqLiveSame.Header.Set("DPoP", pCanceled)
	if _, err := Verify(reqLiveSame, Check{
		URL:         target,
		AccessToken: token,
		Thumbprint:  key.thumbprint,
		Replay:      replays.Claim,
	}); err != nil {
		t.Fatalf("live Verify after canceled request failed: %v", err)
	}

	// 3) Immediate refetch with the same current nonce and a fresh unique jti succeeds.
	p2 := key.proof(t, http.MethodGet, target, token, n1, "")
	req2 := httptest.NewRequest(http.MethodGet, target, nil)
	req2.Header.Set("DPoP", p2)
	if _, err := Verify(req2, Check{
		URL:          target,
		AccessToken:  token,
		Thumbprint:   key.thumbprint,
		Replay:       replays.Claim,
		Nonces:       nonces,
		RequireNonce: true,
	}); err != nil {
		t.Fatalf("refetch after aborted request failed: %v", err)
	}

	// 4) Replaying p2 is still refused as ErrReplay.
	reqReplay := httptest.NewRequest(http.MethodGet, target, nil)
	reqReplay.Header.Set("DPoP", p2)
	if _, err := Verify(reqReplay, Check{
		URL:          target,
		AccessToken:  token,
		Thumbprint:   key.thumbprint,
		Replay:       replays.Claim,
		Nonces:       nonces,
		RequireNonce: true,
	}); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed proof err = %v, want ErrReplay", err)
	}
}

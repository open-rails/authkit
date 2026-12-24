package critical_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/open-rails/authkit/keys"
	"github.com/open-rails/authkit/verify"
	riverkit "github.com/open-rails/helpers/river"
	"github.com/open-rails/migratekit"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
)

// writeKeyFile writes a key file and gives it mode, whatever the umask.
func writeKeyFile(t *testing.T, dir, name string, data []byte, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(dir, name)
	noError(t, os.WriteFile(path, data, 0o600))
	noError(t, os.Chmod(path, mode))
}

// keysJSON is a keys.json whose one signing key is a fresh RSA key named kid.
func keysJSON(t *testing.T, kid string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	noError(t, err)
	data, err := json.Marshal(map[string]any{
		"signing_keys": []map[string]string{{"kid": kid, "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}},
	})
	noError(t, err)
	return data
}

// startRefused asserts New refuses cfg/deps, naming why.
// watchKeys is keys.Watch of dir, closed with the test.
func watchKeys(t *testing.T, dir string) keys.Source {
	t.Helper()
	src, err := keys.Watch(dir, nil)
	noError(t, err)
	t.Cleanup(src.Close)
	return src
}

func startRefused(t *testing.T, cfg authkit.Config, deps authkit.Deps, reason string) {
	t.Helper()
	client, err := authkit.New(t.Context(), cfg, deps)
	if client != nil {
		_ = client.Close(context.Background())
	}
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("New = %v, want a refusal naming %q", err, reason)
	}
}

// tenantReads holds the first replica to look for the database's tenant until
// the second has looked too, or two seconds when a lock keeps it waiting: with
// no lock, both find none.
type tenantReads struct {
	reads atomic.Int32
	both  chan struct{}
}

type tenantReadKey struct{}

func (*tenantReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "-- name: FirstTwoTenants ") {
		return context.WithValue(ctx, tenantReadKey{}, true)
	}
	return ctx
}

func (r *tenantReads) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(tenantReadKey{}) == nil {
		return
	}
	switch r.reads.Add(1) {
	case 1:
		select {
		case <-r.both:
		case <-time.After(2 * time.Second):
		}
	case 2:
		close(r.both)
	}
}

// Serial: it diverts slog.Default, sets the environment and shares Redis.
func TestCriticalRuntime(t *testing.T) {
	t.Run("AK-J01-C01_concurrent_boot_preserves_one_authority", func(t *testing.T) {
		f := newFixture(t)
		// A schema no one has migrated: both replicas find it empty.
		schema := "critical_" + strings.ReplaceAll(iam.NewTenantID().String(), "-", "")
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, err := f.pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
			noError(t, err)
		})
		cfg, deps := f.cfg, f.deps
		cfg.Database = authkit.DatabaseConfig{Schema: schema, RiverSchema: schema}
		deps.Postgres = tracedPool(t, &tenantReads{both: make(chan struct{})})

		var clients [2]*authkit.Client
		var errs [2]error
		var wg sync.WaitGroup
		for i := range clients {
			wg.Go(func() { clients[i], errs[i] = authkit.New(t.Context(), cfg, deps) })
		}
		wg.Wait()
		for _, client := range clients {
			if client != nil {
				t.Cleanup(func() { noError(t, client.Close(context.Background())) })
			}
		}
		noError(t, errors.Join(errs[:]...))

		var replicas [2]*fixture
		for i, client := range clients {
			replicas[i] = &fixture{auth: client, out: f.out, cfg: cfg, deps: deps, dpop: f.dpop, t: t, tenant: client.TenantID(), pool: f.pool, schema: schema, roles: f.roles}
			replicas[i].server = httptest.NewServer(client.Handler())
			t.Cleanup(replicas[i].server.Close)
		}
		if ids := replicas[0].tenantIDs(t); len(ids) != 1 || replicas[0].tenant != ids[0] || replicas[1].tenant != ids[0] {
			t.Fatalf("replicas serve tenants %s and %s, the database holds %v", replicas[0].tenant, replicas[1].tenant, ids)
		}
		// Each signs in the account the other made.
		for i, replica := range replicas {
			other := replicas[1-i]
			token := replica.signIn(t, other.user(t)).AccessToken
			claims, err := verifyToken(t, other.auth, token)
			noError(t, err)
			noError(t, other.auth.CheckSession(t.Context(), claims))
		}
	})
	t.Run("AK-J01-C02_restart_validates_existing_schema", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		session := f.signIn(t, u)
		noError(t, f.auth.Close(t.Context()))
		cfg := f.cfg
		cfg.Database.SkipMigrations = true
		restarted, err := authkit.New(t.Context(), cfg, f.deps)
		noError(t, err)
		t.Cleanup(func() { noError(t, restarted.Close(context.Background())) })
		got, err := restarted.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if got.ID != u.ID {
			t.Fatal("restart lost committed account")
		}
		claims, err := verifyToken(t, restarted, session.AccessToken)
		noError(t, err)
		noError(t, restarted.CheckSession(t.Context(), claims))
		if err := restarted.Ready(t.Context()); err == nil {
			t.Fatal("unstarted required worker fleet reported ready")
		}
		noError(t, restarted.Start(context.Background()))
		noError(t, restarted.Ready(t.Context()))
	})
	t.Run("AK-J01-C09_a_schema_an_earlier_chain_built_is_refused", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		noError(t, f.auth.Close(t.Context()))
		// Every schema built before v1.58.0 ran a 0001 with other content.
		tag, err := f.pool.Exec(t.Context(), `UPDATE public.migrations SET content_sha256 = md5(content_sha256) WHERE app = 'authkit' AND schema = $1 AND sequence = 1`, f.schema)
		noError(t, err)
		if tag.RowsAffected() != 1 {
			t.Fatalf("the ledger holds %d records of the schema's 0001", tag.RowsAffected())
		}
		const rebuild = "a database built before v1.58.0 is rebuilt"
		err = authkit.Migrate(t.Context(), f.pool, f.cfg.Database)
		if !errors.Is(err, migratekit.ErrMigrationEdited) || !strings.Contains(err.Error(), rebuild) {
			t.Fatalf("Migrate = %v, want the edited migration refused, naming the rebuild", err)
		}
		startRefused(t, f.cfg, f.deps, rebuild)
		validating := f.cfg
		validating.Database.SkipMigrations = true
		client, err := authkit.New(t.Context(), validating, f.deps)
		if client != nil {
			_ = client.Close(context.Background())
		}
		if !errors.Is(err, authkit.ErrMigrationsRequired) || !errors.Is(err, migratekit.ErrMigrationEdited) || !strings.Contains(err.Error(), rebuild) {
			t.Fatalf("a validating start = %v, want the edited migration refused, naming the rebuild", err)
		}
		// Nothing was applied or removed.
		var accounts int
		noError(t, f.pool.QueryRow(t.Context(), `SELECT count(*) FROM `+pgx.Identifier{f.schema, "users"}.Sanitize()+` WHERE id = $1`, u.ID).Scan(&accounts))
		if accounts != 1 {
			t.Fatal("a refused migration changed the schema")
		}
	})
	t.Run("AK-J01-C03_unreachable_database_fails_closed", func(t *testing.T) {
		f := newFixture(t)
		bad, err := pgxpool.New(t.Context(), "postgres://critical:unreachable@127.0.0.1:1/critical?sslmode=disable&connect_timeout=1")
		noError(t, err)
		defer bad.Close()
		deps := f.deps
		deps.Postgres = bad
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		client, err := authkit.New(ctx, f.cfg, deps)
		if err == nil || client != nil {
			if client != nil {
				_ = client.Close(context.Background())
			}
			t.Fatal("deployment with unavailable durable store started")
		}
	})
	t.Run("AK-J01-C04_close_preserves_borrowed_pool_and_fleet", func(t *testing.T) {
		f := newFixture(t)
		fleet, err := riverkit.New(t.Context(), f.pool, &river.Config{Schema: f.schema}, f.auth.RiverJobs())
		noError(t, err)
		noError(t, fleet.Start(context.Background()))
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			noError(t, fleet.Stop(ctx))
		})
		noError(t, f.auth.Start(context.Background(), authkit.WithRiverClient(fleet)))
		noError(t, f.auth.Ready(t.Context()))
		view, err := f.auth.ForTenant(t.Context(), f.tenant)
		noError(t, err)
		// Owner decision (2026-12-07): TenantClient omits Start and Close at compile time
		// so a tenant view cannot take ownership of or close the owning Client's runtime lifecycle.
		if _, hasClose := any(view).(interface{ Close(context.Context) error }); hasClose {
			t.Fatal("tenant view exposed Close on runtime lifecycle")
		}
		if _, hasStart := any(view).(interface {
			Start(context.Context, ...authkit.StartOption) error
		}); hasStart {
			t.Fatal("tenant view exposed Start on runtime lifecycle")
		}
		noError(t, f.auth.Ready(t.Context()))
		noError(t, f.auth.Close(t.Context()))
		noError(t, f.pool.Ping(t.Context()))
		select {
		case <-fleet.Stopped():
			t.Fatal("AuthKit closed its host-owned River fleet")
		default:
		}
	})
	t.Run("AK-J01-C05_writable_key_files_refuse_startup_and_reload", func(t *testing.T) {
		f := newFixture(t)
		deps := f.deps
		deps.KeySource = nil
		cfg := f.cfg
		watchRefused := func(dir string) {
			t.Helper()
			if src, err := keys.Watch(dir, nil); err == nil || !strings.Contains(err.Error(), "group/world-writable") {
				if src != nil {
					src.Close()
				}
				t.Fatalf("keys.Watch = %v, want a group/world-writable refusal", err)
			}
		}
		for _, mode := range []os.FileMode{0o620, 0o602} {
			dir := t.TempDir()
			writeKeyFile(t, dir, "keys.json", keysJSON(t, "writable"), mode)
			watchRefused(dir)
		}
		dir := t.TempDir()
		writeKeyFile(t, dir, "keys.json", keysJSON(t, "readonly"), 0o440)
		writeKeyFile(t, dir, "totp.key", []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o660)
		watchRefused(dir)
		noError(t, os.Chmod(filepath.Join(dir, "totp.key"), 0o440))
		deps.KeySource = watchKeys(t, dir)
		client, err := authkit.New(t.Context(), cfg, deps)
		noError(t, err)
		noError(t, client.Close(context.Background()))

		// A rotation rendered writable keeps serving the last good keys.
		dir = t.TempDir()
		writeKeyFile(t, dir, "keys.json", keysJSON(t, "first"), 0o600)
		src, err := keys.Watch(dir, nil)
		noError(t, err)
		t.Cleanup(src.Close)
		writeKeyFile(t, dir, "keys.json", keysJSON(t, "second"), 0o660)
		if err := src.Reload(); err == nil || keys.SignerFor(src, "").KID() != "first" {
			t.Fatalf("writable keys.json was swapped in: %v, active %s", err, keys.SignerFor(src, "").KID())
		}
		noError(t, os.Chmod(filepath.Join(dir, "keys.json"), 0o600))
		noError(t, src.Reload())
		if keys.SignerFor(src, "").KID() != "second" {
			t.Fatal("corrected keys.json was not loaded")
		}
	})
	t.Run("AK-J01-C06_issuer_and_frontend_are_https_but_on_loopback", func(t *testing.T) {
		f := newFixture(t)
		for _, c := range []struct{ issuer, base string }{
			{"myapp", ""},
			{"myapp", "https://myapp.example"},
			{"http://myapp.example", ""},
			{"http://10.0.0.5:8080", ""},
			{"ftp://myapp.example", ""},
			{"https://myapp.example", "http://myapp.example"},
		} {
			cfg := f.cfg
			cfg.Issuer, cfg.FrontendURL = c.issuer, c.base
			startRefused(t, cfg, f.deps, "must be")
		}
		for _, issuer := range []string{"http://localhost:8080", "http://127.0.0.1:4780/auth", "http://[::1]:9000"} {
			cfg := f.cfg
			cfg.Issuer, cfg.FrontendURL = issuer, ""
			client, err := authkit.New(t.Context(), cfg, f.deps)
			noError(t, err)
			noError(t, client.Close(context.Background()))
		}
	})
	t.Run("AK-J01-C07_logs_only_through_the_injected_logger", func(t *testing.T) {
		stray := divertDefaultLog(t)
		logs := &logRecords{}
		logger := slog.New(logs)
		keyDir := t.TempDir()
		writeKeyFile(t, keyDir, "keys.json", keysJSON(t, "logged"), 0o444)
		if os.Getenv("AUTHKIT_TEST_REDIS_URL") == "" {
			t.Fatal("Redis fixture required")
		}
		u, err := url.Parse(os.Getenv("AUTHKIT_TEST_REDIS_URL"))
		noError(t, err)
		link := newDatabaseLink(t, u.Host)
		u.Host = link.listener.Addr().String()
		opts, err := redis.ParseURL(u.String())
		noError(t, err)
		opts.MaxRetries = -1
		opts.DialTimeout, opts.ReadTimeout, opts.WriteTimeout = time.Second, time.Second, time.Second
		rdb := redis.NewClient(opts)
		t.Cleanup(func() { _ = rdb.Close() })
		noError(t, rdb.Ping(t.Context()).Err())

		// A fresh schema: AuthKit's and River's migrators run, the signing
		// keys are world-readable, and AuthKit starts its own River fleet.
		keySource, err := keys.Watch(keyDir, logger)
		noError(t, err)
		t.Cleanup(keySource.Close)
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) { d.Logger, d.KeySource, d.Redis = logger, keySource, rdb }))
		noError(t, f.auth.Start(context.Background()))
		session := f.signIn(t, f.user(t))
		// A permission gate over the Client with no group on the request.
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
		authtest.Authorize(t, f.auth, r, session.AccessToken)
		w := httptest.NewRecorder()
		verify.RequirePermission(f.auth, f.read)(http.NotFoundHandler()).ServeHTTP(w, r)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("ungrouped permission gate answered %d", w.Code)
		}
		// Redis goes away under the HTTP service's rate limiter.
		link.cut()
		f.call(t, "GET", "/capabilities", "", nil).want(t, http.StatusOK, "")
		_, err = authkit.ParseBootstrapManifestYAML([]byte("users:\n  - username: logged\n    email: logged@example.com\n    nickname: Logged\n"), logger)
		noError(t, err)
		noError(t, f.auth.Close(t.Context()))

		for _, want := range []string{
			"Applied migration",                // River's migrator
			"River client started",             // AuthKit's own River fleet
			"key file is world-readable",       // keys.Watch
			"RequirePermission found no group", // verify's gate, through Client.Logger
			"Redis rate limiting failed",       // the HTTP service
			"ignoring unknown key",             // the bootstrap manifest parser
		} {
			if !logs.has(want) {
				t.Errorf("Deps.Logger never heard %q", want)
			}
		}
		if got := stray.messages(); len(got) > 0 {
			t.Fatalf("AuthKit logged on slog.Default(): %q", got)
		}
	})
	t.Run("AK-J01-C08_development_keys_sign_only_for_a_loopback_issuer", func(t *testing.T) {
		f := newFixture(t)
		deps := f.deps
		deps.KeySource = nil
		local := f.cfg
		local.Issuer, local.FrontendURL = "http://localhost:4780", ""

		// A loopback issuer generates its keys into its development directory
		// and signs with them across restarts.
		state := t.TempDir()
		t.Setenv("XDG_STATE_HOME", state)
		id := sha256.Sum256([]byte(local.Issuer))
		dir := filepath.Join(state, "authkit", "development", hex.EncodeToString(id[:]))
		var signed []byte
		for range 2 {
			client, err := authkit.New(t.Context(), local, deps)
			noError(t, err)
			token, err := client.Sessions().MintAccessToken(t.Context(), authtest.NewUser(t, client).ID, iam.AccessTokenOptions{})
			noError(t, err)
			_, err = verifyToken(t, client, token.Value)
			noError(t, err)
			noError(t, client.Close(context.Background()))
			keyFile, err := os.ReadFile(filepath.Join(dir, "keys.json"))
			noError(t, err)
			if signed != nil && string(signed) != string(keyFile) {
				t.Fatal("a restart regenerated the development keys")
			}
			signed = keyFile
		}

		// Development signs with ML-DSA-65 first, then an RSA key for OIDC's RS256.
		deps.KeySource = watchKeys(t, dir)
		if algs := keys.Algorithms(deps.KeySource); !slices.Equal(algs, []string{"ML-DSA-65", "RS256"}) {
			t.Fatalf("development keys sign %v, want ML-DSA-65 then RS256", algs)
		}

		// The same keys under a real issuer refuse to boot.
		production := f.cfg
		startRefused(t, production, deps, "development keys cannot sign for "+production.Issuer+": provision real keys")

		// A real issuer never generates, and provisioned keys serve any issuer.
		deps.KeySource = nil
		startRefused(t, production, deps, "keys.json not found")
		if entries, err := os.ReadDir(filepath.Join(state, "authkit", "development")); err != nil || len(entries) != 1 {
			t.Fatalf("a real issuer wrote keys: %v", err)
		}
		provisioned := t.TempDir()
		writeKeyFile(t, provisioned, "keys.json", keysJSON(t, "provisioned"), 0o600)
		deps.KeySource = watchKeys(t, provisioned)
		for _, cfg := range []authkit.Config{production, local} {
			client, err := authkit.New(t.Context(), cfg, deps)
			noError(t, err)
			noError(t, client.Close(context.Background()))
		}
	})
	t.Run("AK-J01-C10_development_keys_from_before_v1_65_are_rewritten", func(t *testing.T) {
		f := newFixture(t)
		logs := &logRecords{}
		deps := f.deps
		deps.KeySource, deps.Logger = nil, slog.New(logs)
		local := f.cfg
		local.Issuer, local.FrontendURL = "http://localhost:4781", ""
		dir := developmentKeyDir(t, local.Issuer)
		writeKeyFile(t, dir, "keys.json", singleKeyJSON(t, "dev-1700000000", true), 0o600)

		// Two starters at once rewrite the file to the same keys.
		clients, errs := make([]*authkit.Client, 2), make([]error, 2)
		var starting sync.WaitGroup
		for i := range clients {
			starting.Go(func() { clients[i], errs[i] = authkit.New(t.Context(), local, deps) })
		}
		starting.Wait()
		for i, c := range clients {
			if errs[i] != nil {
				t.Fatalf("starter %d: %v", i, errs[i])
			}
			t.Cleanup(func() { _ = c.Close(context.Background()) })
		}
		user := authtest.NewUser(t, clients[0])
		for i, c := range clients {
			token, err := c.Sessions().MintAccessToken(t.Context(), user.ID, iam.AccessTokenOptions{})
			noError(t, err)
			if _, err := verifyToken(t, clients[1-i], token.Value); err != nil {
				t.Fatalf("starter %d's token does not verify at the other: %v", i, err)
			}
		}
		rewrites := func() int {
			return len(slices.DeleteFunc(logs.messages(), func(m string) bool { return !strings.Contains(m, "rewrote development keys.json from before v1.65") }))
		}
		if n := rewrites(); n < 1 || n > len(clients) {
			t.Fatalf("%d rewrites logged for %d starters", n, len(clients))
		}

		// ML-DSA-65 signs first, then the old RSA key under its kid, still
		// marked as development keys.
		src := watchKeys(t, dir)
		if algs := keys.Algorithms(src); !slices.Equal(algs, []string{"ML-DSA-65", "RS256"}) {
			t.Fatalf("rewritten development keys sign %v, want ML-DSA-65 then RS256", algs)
		}
		if kid := keys.SignerFor(src, "RS256").KID(); kid != "dev-1700000000" {
			t.Fatalf("the RSA key is under kid %q, want its own", kid)
		}
		if !src.(*keys.FileSource).Development() {
			t.Fatal("the rewritten keys lost their development mark")
		}

		// A restart leaves the rewritten file alone.
		rewritten, err := os.ReadFile(filepath.Join(dir, "keys.json"))
		noError(t, err)
		logged := rewrites()
		restarted, err := authkit.New(t.Context(), local, deps)
		noError(t, err)
		noError(t, restarted.Close(context.Background()))
		again, err := os.ReadFile(filepath.Join(dir, "keys.json"))
		noError(t, err)
		if string(again) != string(rewritten) || rewrites() != logged {
			t.Fatal("a restart rewrote development keys already in the new shape")
		}
	})
	t.Run("AK-J01-C11_keys_from_before_v1_65_are_refused_naming_the_fix", func(t *testing.T) {
		f := newFixture(t)
		deps := f.deps
		deps.KeySource = nil
		local := f.cfg
		local.Issuer, local.FrontendURL = "http://localhost:4782", ""
		refusesWithFix := func(t *testing.T, err error, file string) {
			t.Helper()
			if err == nil {
				t.Fatalf("keys.json before v1.65 at %s was accepted", file)
			}
			for _, want := range []string{file, "AuthKit v1.65.0", "github.com/open-rails/authkit/cmd/keygen", "delete a development issuer's key directory"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not name %q", err, want)
				}
			}
		}

		// Unmarked keys in a loopback issuer's development directory (from
		// releases before v1.54) refuse startup and stay as they are.
		dir := developmentKeyDir(t, local.Issuer)
		unmarked := singleKeyJSON(t, "dev-1600000000", false)
		writeKeyFile(t, dir, "keys.json", unmarked, 0o600)
		client, err := authkit.New(t.Context(), local, deps)
		if client != nil {
			_ = client.Close(context.Background())
		}
		refusesWithFix(t, err, filepath.Join(dir, "keys.json"))
		if kept, err := os.ReadFile(filepath.Join(dir, "keys.json")); err != nil || string(kept) != string(unmarked) {
			t.Fatalf("refused keys were changed: %v", err)
		}

		// keys.Watch and keys.ParseJSON rewrite nothing, development keys
		// included.
		for _, development := range []bool{false, true} {
			provisioned := t.TempDir()
			doc := singleKeyJSON(t, "provisioned", development)
			writeKeyFile(t, provisioned, "keys.json", doc, 0o600)
			_, err := keys.Watch(provisioned, nil)
			refusesWithFix(t, err, filepath.Join(provisioned, "keys.json"))
			_, err = keys.ParseJSON(doc)
			refusesWithFix(t, err, "")
		}
	})
}

// developmentKeyDir is a loopback issuer's development key directory under
// a new XDG_STATE_HOME.
func developmentKeyDir(t *testing.T, issuer string) string {
	t.Helper()
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	id := sha256.Sum256([]byte(issuer))
	dir := filepath.Join(state, "authkit", "development", hex.EncodeToString(id[:]))
	noError(t, os.MkdirAll(dir, 0o700))
	return dir
}

// singleKeyJSON is keys.json in its shape before v1.65: an RSA key under kid,
// marked as AuthKit-generated development keys when development.
func singleKeyJSON(t *testing.T, kid string, development bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	noError(t, err)
	doc := map[string]any{
		"active_key_id":          kid,
		"active_private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		"public_keys":            map[string]string{},
	}
	if development {
		doc["development"] = true
	}
	data, err := json.Marshal(doc)
	noError(t, err)
	return data
}

// logRecords is a slog.Handler keeping every record's message.
type logRecords struct {
	mu   sync.Mutex
	msgs []string
}

func (l *logRecords) Enabled(context.Context, slog.Level) bool { return true }
func (l *logRecords) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, r.Message)
	return nil
}
func (l *logRecords) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logRecords) WithGroup(string) slog.Handler      { return l }

func (l *logRecords) messages() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.msgs)
}

func (l *logRecords) has(substr string) bool {
	return slices.ContainsFunc(l.messages(), func(m string) bool { return strings.Contains(m, substr) })
}

// divertDefaultLog points slog.Default(), and the standard library's log
// with it, at a recorder until the test ends.
func divertDefaultLog(t *testing.T) *logRecords {
	t.Helper()
	stray := &logRecords{}
	prev, out, flags := slog.Default(), stdlog.Writer(), stdlog.Flags()
	slog.SetDefault(slog.New(stray))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		stdlog.SetOutput(out)
		stdlog.SetFlags(flags)
	})
	return stray
}

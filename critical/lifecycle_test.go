package critical_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	riverkit "github.com/open-rails/helpers/river"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// cutoffBarrier pauses the real deletion scans at the PostgreSQL driver
// boundary, each until released. It changes no query or result. The test can
// then age only its owned timestamp fixtures relative to the exact cutoff the
// worker actually obtained from PG. A wall-clock sample before starting the
// worker cannot exercise equality.
type cutoffBarrier struct {
	arrived  chan time.Time
	releases []chan struct{}
	once     []sync.Once
	scans    atomic.Int32
}

func newCutoffBarrier(t *testing.T, pauses int) *cutoffBarrier {
	b := &cutoffBarrier{arrived: make(chan time.Time, pauses), releases: make([]chan struct{}, pauses), once: make([]sync.Once, pauses)}
	for i := range b.releases {
		b.releases[i] = make(chan struct{})
	}
	t.Cleanup(func() {
		for i := range b.releases {
			b.release(i)
		}
	})
	return b
}

func (b *cutoffBarrier) release(scan int) { b.once[scan].Do(func() { close(b.releases[scan]) }) }

// cutoff is the next paused scan's cutoff.
func (b *cutoffBarrier) cutoff(t *testing.T) time.Time {
	t.Helper()
	select {
	case at := <-b.arrived:
		return at
	case <-time.After(10 * time.Second):
		t.Fatal("real deletion sweep did not reach its database cutoff")
		return time.Time{}
	}
}

func (b *cutoffBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(data.SQL, "-- name: AccountDeletionsDue :many") {
		return ctx
	}
	scan := int(b.scans.Add(1)) - 1
	if scan >= len(b.releases) {
		return ctx
	}
	select {
	case b.arrived <- data.Args[0].(time.Time):
	case <-ctx.Done():
		return ctx
	}
	select {
	case <-b.releases[scan]:
	case <-ctx.Done():
	}
	return ctx
}

func (*cutoffBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (f *fixture) startFleet(t *testing.T) *river.Client[pgx.Tx] {
	t.Helper()
	fleet, err := riverkit.New(t.Context(), f.deps.Postgres, &river.Config{Schema: f.schema}, f.auth.RiverJobs())
	noError(t, err)
	noError(t, fleet.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		noError(t, fleet.Stop(ctx))
	})
	noError(t, f.auth.Start(context.Background(), authkit.WithRiverClient(fleet)))
	return fleet
}

// retrySweep runs the owned job of kind now and waits for that run: a due
// job's scheduled next run when it has one, else its latest completed run.
func (f *fixture) retrySweep(t *testing.T, fleet *river.Client[pgx.Tx], kind, issuer string) {
	t.Helper()
	var selected *rivertype.JobRow
	eventually(t, "settled owned sweep", func() bool {
		selected = nil
		page, err := fleet.JobList(t.Context(), river.NewJobListParams().Kinds(kind).First(100))
		noError(t, err)
		for _, job := range page.Jobs {
			var args struct {
				Schema string `json:"schema"`
				Issuer string `json:"issuer"`
			}
			decode(t, job.EncodedArgs, &args)
			if args.Schema != f.schema || args.Issuer != issuer {
				continue
			}
			switch job.State {
			case rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning:
				return false
			case rivertype.JobStateScheduled, rivertype.JobStateRetryable:
				selected = job
			case rivertype.JobStateCompleted:
				if selected == nil || selected.State == rivertype.JobStateCompleted && job.ID > selected.ID {
					selected = job
				}
			}
		}
		return selected != nil
	})
	previous := selected.AttemptedAt
	_, err := fleet.JobRetry(t.Context(), selected.ID)
	noError(t, err)
	eventually(t, "owned sweep retry completed", func() bool {
		job, err := fleet.JobGet(t.Context(), selected.ID)
		noError(t, err)
		if job.State == rivertype.JobStateDiscarded || job.State == rivertype.JobStateCancelled {
			t.Fatalf("sweep did not execute: %s %v", job.State, job.Errors)
		}
		ran := job.AttemptedAt != nil && (previous == nil || job.AttemptedAt.After(*previous))
		return ran && (job.State == rivertype.JobStateCompleted || job.State == rivertype.JobStateScheduled)
	})
}
func goodBatch(t *testing.T, rows []iam.OpResult, err error) {
	t.Helper()
	noError(t, err)
	for _, row := range rows {
		if row.Err != nil {
			t.Fatalf("public batch item%s failed: %v", row.ID, row.Err)
		}
	}
}
func (f *fixture) purged(t *testing.T, id string) {
	t.Helper()
	eventually(t, "account purge visible through public lookup", func() bool {
		_, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(id))
		if errors.Is(err, iam.ErrUserNotFound) {
			return true
		}
		noError(t, err)
		return false
	})
}

func TestCriticalAccountLifecycle(t *testing.T) {
	t.Parallel()
	t.Run("AK-J25-C01_ban_authority_and_last_owner_survive_adversarial_calls", func(t *testing.T) {
		f := newFixture(t)
		group, owner, who := f.ownedGroup(t)
		if err := f.auth.Users().Ban(t.Context(), who, owner.ID, iam.Ban{}); !errors.Is(err, iam.ErrCannotTargetSelf) {
			t.Fatalf("self ban was accepted: %v", err)
		}
		if err := f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), owner.ID, iam.Ban{}); !errors.Is(err, iam.ErrLastOwner) {
			t.Fatalf("last owner was disabled: %v", err)
		}
		u := f.user(t)
		token := f.signIn(t, u)
		intruder := f.identity(t, token.AccessToken)
		if err := f.auth.Users().Ban(t.Context(), intruder, owner.ID, iam.Ban{}); !errors.Is(err, iam.ErrInsufficientAuthority) {
			t.Fatalf("unprivileged peer ban: %v", err)
		}
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), u.ID, iam.Ban{}))
		noError(t, f.auth.Users().Unban(t.Context(), iam.SystemIdentity(), u.ID))
		f.signIn(t, u)
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("unban revived a retired session")
		}
		roles, err := f.auth.Groups().Roles(t.Context(), iam.GroupByID(group.ID), []iam.Subject{iam.UserSubject(owner.ID)})
		noError(t, err)
		if roles[iam.UserSubject(owner.ID)] != f.shop.Owner {
			t.Fatal("refused calls changed owner authority")
		}
	})
	t.Run("AK-J25-C02_soft_delete_tombstones_and_authorized_restore", func(t *testing.T) {
		checkNativeCallbackTenants(t)
		f := newFixture(t)
		f.startFleet(t)
		u := f.user(t)
		token := f.signIn(t, u)
		rows, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		_, err = f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		if !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatal("deleted account remained in ordinary reads")
		}
		deleted, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if deleted.DeletedAt == nil {
			t.Fatal("deleted account lost its recovery record")
		}
		public, err := f.auth.Users().Public(t.Context(), []string{u.ID})
		noError(t, err)
		tombstone := public[u.ID]
		if tombstone.ID != u.ID || !tombstone.Deleted || tombstone.Username != "" || tombstone.CreatedAt != nil || len(tombstone.PublicMetadata) != 0 {
			t.Fatal("deleted account leaked its old public profile")
		}
		rows, err = f.auth.Users().Restore(t.Context(), auth.Identity{}, []string{u.ID})
		noError(t, err)
		if len(rows) != 1 || rows[0].Err == nil {
			t.Fatal("unverified identity restored an account")
		}
		rows, err = f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		restored, err := f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if restored.DeletedAt != nil {
			t.Fatal("authorized restoration did not reopen the account")
		}
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("restore revived old credentials")
		}
	})
	t.Run("AK-J25-C03_due_boundary_and_startup_catchup_respect_scan_cutoff", func(t *testing.T) {
		var mu sync.Mutex
		seen := map[string]iam.UserDeletion{}
		barrier := newCutoffBarrier(t, 2)
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			cfg := d.Postgres.Config()
			cfg.ConnConfig.Tracer = barrier
			pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
			noError(t, err)
			t.Cleanup(pool.Close)
			d.Postgres = pool
			d.OnPurge = func(_ context.Context, deletion iam.UserDeletion) error {
				mu.Lock()
				seen[deletion.UserID] = deletion
				mu.Unlock()
				return nil
			}
		}))
		created := time.Now().UTC().Add(-60 * 24 * time.Hour)
		deleted := created.Add(29 * 24 * time.Hour)
		imported, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{Username: "beforedue", CreatedAt: &created, DeletedAt: &deleted}, {Username: "atdue", CreatedAt: &created, DeletedAt: &deleted}, {Username: "pastdue", CreatedAt: &created, DeletedAt: &deleted}}, iam.ImportOptions{})
		noError(t, err)
		if imported.Inserted != 3 {
			t.Fatalf("due fixture rejected: %+v", imported)
		}
		f.startFleet(t)
		anchor := barrier.cutoff(t)
		// Only these imported fixture timestamps are adjusted. Lifecycle state,
		// recipients, receipts and all purge effects still come from AuthKit.
		tx, err := f.pool.Begin(t.Context())
		noError(t, err)
		defer tx.Rollback(context.Background())
		for i, offset := range []time.Duration{time.Microsecond, 0, -time.Microsecond} {
			purgeAt := anchor.Add(offset)
			deletedAt := purgeAt.Add(-30 * 24 * time.Hour)
			_, err = tx.Exec(t.Context(), "UPDATE "+pgx.Identifier{f.schema, "users"}.Sanitize()+" SET deleted_at=$2 WHERE id=$1", imported.Rows[i].UserID, deletedAt)
			noError(t, err)
			_, err = tx.Exec(t.Context(), "UPDATE "+pgx.Identifier{f.schema, "account_deletions"}.Sanitize()+" SET deleted_at=$2, purge_at=$3 WHERE user_id=$1", imported.Rows[i].UserID, deletedAt, purgeAt)
			noError(t, err)
		}
		noError(t, tx.Commit(t.Context()))
		barrier.release(0)
		f.purged(t, imported.Rows[1].UserID)
		f.purged(t, imported.Rows[2].UserID)
		// The next pass comes for the account past the cutoff, at its deadline.
		if next := barrier.cutoff(t); next.Before(anchor.Add(time.Microsecond)) {
			t.Fatalf("next pass's cutoff %s is before its deadline", next)
		}
		still, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(imported.Rows[0].UserID))
		noError(t, err)
		if still.DeletedAt == nil {
			t.Fatal("account beyond the fixed scan cutoff was purged")
		}
		mu.Lock()
		if len(seen) != 2 {
			t.Fatalf("cleanup targeted%d accounts", len(seen))
		}
		mu.Unlock()
		barrier.release(1)
		f.purged(t, imported.Rows[0].UserID)
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 3 || !seen[imported.Rows[0].UserID].PurgeAt.Equal(anchor.Add(time.Microsecond)) {
			t.Fatalf("next pass purged%d accounts", len(seen))
		}
		for _, record := range seen {
			if record.PurgeAt.Sub(record.DeletedAt) != 30*24*time.Hour || record.TenantID != f.tenant {
				t.Fatal("cleanup obligation lost its fixed window or tenant")
			}
		}
		if !seen[imported.Rows[1].UserID].PurgeAt.Equal(anchor) {
			t.Fatal("at-boundary import changed its declared purge deadline")
		}
	})
	t.Run("AK-J25-C04_finalization_fences_a_concurrent_restore", func(t *testing.T) {
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.OnPurge = func(ctx context.Context, _ iam.UserDeletion) error {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}))
		f.startFleet(t)
		u := f.user(t)
		rows, err := f.auth.Users().Purge(t.Context(), []string{u.ID})
		goodBatch(t, rows, err)
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("real cleanup worker did not reach its external obligation")
		}
		rows, err = f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{u.ID})
		noError(t, err)
		if len(rows) != 1 || rows[0].Err == nil {
			t.Fatal("restore crossed an irreversible finalization")
		}
		if e, ok := iam.AsError(rows[0].Err); !ok || e.Code() != "account_recovery_expired" {
			t.Fatalf("restore failure=%v", rows[0].Err)
		}
		once.Do(func() { close(release) })
		f.purged(t, u.ID)
	})
	t.Run("AK-J25-C05_failed_callback_retries_without_holding_the_one_slot_pool", func(t *testing.T) {
		var client *authkit.Client
		var attempts atomic.Int32
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			cfg := d.Postgres.Config()
			cfg.MaxConns = 1
			pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
			noError(t, err)
			t.Cleanup(pool.Close)
			d.Postgres = pool
			d.OnPurge = func(ctx context.Context, deletion iam.UserDeletion) error {
				user, err := client.Users().GetIncludingDeleted(ctx, iam.UserByID(deletion.UserID))
				if err != nil {
					return err
				}
				if user.ID != deletion.UserID {
					return errors.New("callback read wrong account")
				}
				if attempts.Add(1) == 1 {
					return errors.New("external cleanup temporarily unavailable")
				}
				return nil
			}
		}))
		client = f.auth
		fleet := f.startFleet(t)
		u := f.user(t)
		rows, err := f.auth.Users().Purge(t.Context(), []string{u.ID})
		goodBatch(t, rows, err)
		eventually(t, "first failed external cleanup", func() bool { return attempts.Load() >= 1 })
		_, err = f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		f.retrySweep(t, fleet, "authkit_account_delete_due", authtest.Issuer)
		f.purged(t, u.ID)
		if attempts.Load() != 2 {
			t.Fatalf("unexpected callback attempts%d", attempts.Load())
		}
	})
	t.Run("AK-J25-C06_duplicate_and_late_sweeps_do_not_resurrect_or_repeat_effects", func(t *testing.T) {
		var calls atomic.Int32
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.OnPurge = func(context.Context, iam.UserDeletion) error { calls.Add(1); return nil }
		}))
		fleet := f.startFleet(t)
		u := f.user(t)
		rows, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		rows, err = f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		f.retrySweep(t, fleet, "authkit_account_delete_due", authtest.Issuer)
		_, err = f.auth.Users().Get(t.Context(), iam.UserByID(u.ID))
		noError(t, err)
		if calls.Load() != 0 {
			t.Fatal("late sweep erased a restored account")
		}
		rows, err = f.auth.Users().Purge(t.Context(), []string{u.ID})
		goodBatch(t, rows, err)
		f.purged(t, u.ID)
		f.retrySweep(t, fleet, "authkit_account_delete_due", authtest.Issuer)
		if calls.Load() != 1 {
			t.Fatalf("completed cleanup repeated%d times", calls.Load())
		}
		page, err := f.auth.Events().List(t.Context(), iam.EventQuery{Types: []string{"user.purged"}})
		noError(t, err)
		if len(page.Events) != 1 || page.Events[0].UserID != u.ID {
			t.Fatal("purge replay duplicated or lost the retained fact")
		}
	})
	t.Run("AK-J25-C07_account_retirement_ends_user_credentials_but_not_group_automation", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		g, u, who := f.ownedGroup(t)
		replacement := f.user(t)
		f.grant(t, g, replacement, f.shop.Owner)
		session := f.signIn(t, u)
		pat, err := f.auth.PersonalTokens().Create(t.Context(), who, iam.NewPersonalAccessToken{Name: "owner token", GroupID: g.ID, Permissions: []iam.Perm{f.read}})
		noError(t, err)
		key, err := f.auth.APIKeys().Create(t.Context(), who, iam.GroupByID(g.ID), iam.NewAPIKey{Name: "group automation", Role: f.reader})
		noError(t, err)
		proof := f.passwordlessProof(t, u.Email, "code")
		rows, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{u.ID})
		goodBatch(t, rows, err)
		_, err = f.authenticate(t, session.AccessToken)
		if !errors.Is(err, auth.ErrRevoked) {
			t.Fatalf("deleted session retained authority: %v", err)
		}
		_, err = f.auth.PersonalTokens().Resolve(t.Context(), pat.Secret)
		if !errors.Is(err, iam.ErrPersonalAccessTokenInvalid) {
			t.Fatalf("deleted owner's PAT retained authority: %v", err)
		}
		f.confirmCode(t, "/passwordless/confirm", "", proof).want(t, http.StatusUnauthorized, "invalid_code")
		_, err = f.authenticate(t, key.Secret)
		noError(t, err)
	})
	t.Run("AK-J25-C08_purge_runs_at_purge_at_never_before_and_a_restore_prevents_it", func(t *testing.T) {
		var mu sync.Mutex
		called := map[string]time.Time{}
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.OnPurge = func(_ context.Context, deletion iam.UserDeletion) error {
				mu.Lock()
				called[deletion.UserID] = time.Now()
				mu.Unlock()
				return nil
			}
		}))
		const kind = "authkit_account_delete_due"
		fleet, counter := f.startCountedFleet(t)
		if jobs := f.ownedJobs(t, fleet, kind); len(jobs) != 0 {
			t.Fatalf("%d batch jobs with no deletion pending", len(jobs))
		}
		// Imported deletions whose 30 days end a few seconds from now.
		const window = 4 * time.Second
		created := time.Now().Add(-60 * 24 * time.Hour)
		deleted := time.Now().Add(window - 30*24*time.Hour).Truncate(time.Microsecond)
		purgeAt := deleted.Add(30 * 24 * time.Hour)
		imported, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{{Username: "duesoon", CreatedAt: &created, DeletedAt: &deleted}, {Username: "restoredsoon", CreatedAt: &created, DeletedAt: &deleted}}, iam.ImportOptions{})
		noError(t, err)
		if imported.Inserted != 2 {
			t.Fatalf("due fixture rejected: %+v", imported)
		}
		due, restored := imported.Rows[0].UserID, imported.Rows[1].UserID
		jobs := outstanding(f.ownedJobs(t, fleet, kind))
		if len(jobs) != 1 || jobs[0].State != rivertype.JobStateScheduled || !jobs[0].ScheduledAt.Equal(purgeAt) {
			t.Fatalf("deletions scheduled %d batches, want one at %s", len(jobs), purgeAt)
		}
		rows, err := f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{restored})
		goodBatch(t, rows, err)
		for time.Now().Before(purgeAt) {
			if _, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(due)); err != nil {
				t.Fatalf("account gone %s before its purge_at: %v", time.Until(purgeAt), err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		f.purged(t, due)
		mu.Lock()
		at, ok := called[due]
		_, restoredPurged := called[restored]
		mu.Unlock()
		if !ok || at.Before(purgeAt) || at.Sub(purgeAt) > riverLatency+2*time.Second {
			t.Fatalf("purge callback %s after purge_at", at.Sub(purgeAt))
		}
		if _, err := f.auth.Users().Get(t.Context(), iam.UserByID(restored)); err != nil || restoredPurged {
			t.Fatalf("restored account purged: %v", err)
		}
		eventually(t, "the batch done with nothing left", func() bool {
			return len(outstanding(f.ownedJobs(t, fleet, kind))) == 0 && counter.count(kind) == 1
		})
		t.Logf("purged %s after purge_at by the batch's one run; the restored account kept", at.Sub(purgeAt).Round(time.Millisecond))
	})
	t.Run("AK-J25-C09_a_purged_account_leaves_no_session_events", func(t *testing.T) {
		logs := &logRecords{}
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) { d.Logger = slog.New(logs) }))
		fleet := f.startFleet(t)
		// No public read reaches a purged account's history: count its rows.
		events := func(userID string) int {
			t.Helper()
			var n int
			noError(t, f.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{f.schema, "session_events"}.Sanitize()+" WHERE user_id=$1", userID).Scan(&n))
			return n
		}
		gone, kept := f.user(t), f.user(t)
		before := map[string]int{}
		for _, u := range []authtest.User{gone, kept} {
			f.signIn(t, u)
			got, err := f.auth.Imports().SessionEvents(t.Context(), []iam.ImportSessionEvent{{UserID: u.ID, ID: "legacy-sign-in", Kind: iam.SessionEventCreated,
				OccurredAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond), Method: "legacy-logins", IP: "192.0.2.47", UserAgent: "legacy browser"}})
			noError(t, err)
			if len(got.Rows) != 1 || got.Rows[0].Status != iam.SessionEventImported {
				t.Fatalf("history import: %+v", got)
			}
			if before[u.ID] = events(u.ID); before[u.ID] < 2 {
				t.Fatalf("%s has %d session events, want its sign-in and its imported entry", u.ID, before[u.ID])
			}
		}
		// A host reference the purge cannot remove fails it, and the history stays.
		hold := pgx.Identifier{f.schema, "purge_hold"}.Sanitize()
		_, err := f.pool.Exec(t.Context(), "CREATE TABLE "+hold+" (user_id uuid NOT NULL REFERENCES "+pgx.Identifier{f.schema, "users"}.Sanitize()+" (id))")
		noError(t, err)
		_, err = f.pool.Exec(t.Context(), "INSERT INTO "+hold+" VALUES ($1)", gone.ID)
		noError(t, err)
		rows, err := f.auth.Users().Purge(t.Context(), []string{gone.ID})
		goodBatch(t, rows, err)
		eventually(t, "the purge refused by the host's reference", func() bool { return logs.has("failed; will retry") })
		_, err = f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(gone.ID))
		noError(t, err)
		if n := events(gone.ID); n < before[gone.ID] {
			t.Fatalf("a failed purge erased %d of %d session events", before[gone.ID]-n, before[gone.ID])
		}
		_, err = f.pool.Exec(t.Context(), "DROP TABLE "+hold)
		noError(t, err)
		f.retrySweep(t, fleet, "authkit_account_delete_due", authtest.Issuer)
		f.purged(t, gone.ID)
		if n := events(gone.ID); n != 0 {
			t.Fatalf("the purged account left %d session events", n)
		}
		if n := events(kept.ID); n != before[kept.ID] {
			t.Fatalf("another account's history changed with the purge: %d events, want %d", n, before[kept.ID])
		}
	})
}

// One AuthKit runtime serves two explicitly selected account directories. The
// application's policy callback observes the resolved target, not a user-ID
// guess or the default tenant of its construction.
func checkNativeCallbackTenants(t *testing.T) {
	t.Helper()
	if tenant, ok := authkit.TenantFromContext(context.Background()); ok || !tenant.IsZero() {
		t.Fatal("unscoped context invented a target")
	}
	type observed struct {
		tenant       iam.TenantID
		present      bool
		user, client string
	}
	deletion, consent := make(chan observed, 4), make(chan observed, 4)
	var selected atomic.Pointer[http.Handler]
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := selected.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(front.Close)
	var persona iam.Persona
	f := newFixture(t, multiTenant, authtest.WithConfig(func(c *authkit.Config) {
		c.Issuer = front.URL
		persona = c.Roles.Persona("callbackshop", authkit.OAuthClients).Persona
	}), authtest.WithDeps(func(d *authkit.Deps) {
		d.DeletionCheck = func(ctx context.Context, user string) error {
			tenant, ok := authkit.TenantFromContext(ctx)
			deletion <- observed{tenant: tenant, present: ok, user: user}
			return iam.RefuseDeletion("callback policy")
		}
		d.ConsentRevocationCheck = func(ctx context.Context, user, client string) error {
			tenant, ok := authkit.TenantFromContext(ctx)
			consent <- observed{tenant: tenant, present: ok, user: user, client: client}
			return iam.RefuseConsentRevocation("callback policy")
		}
	}))
	f.startFleet(t)
	other := iam.NewTenantID()
	noError(t, f.auth.Tenants().Create(t.Context(), iam.Tenant{ID: other, Slug: "lifecycle-other"}))
	var firstToken string
	for _, tenant := range []iam.TenantID{f.tenant, other} {
		view, err := f.auth.ForTenant(t.Context(), tenant)
		noError(t, err)
		handler := view.Handler()
		selected.Store(&handler)
		caller := &fixture{auth: f.auth, server: front, t: t, dpop: f.dpop, cfg: f.cfg}
		name := "cb" + strings.ReplaceAll(tenant.String(), "-", "")[:12]
		createdUser, err := view.Users().Create(t.Context(), iam.NewUser{Email: name + "@example.com", Username: name, Password: authtest.Password, EmailVerified: true})
		noError(t, err)
		user := authtest.User{User: createdUser, Email: name + "@example.com", Password: authtest.Password}
		session := caller.signIn(t, user)
		if firstToken == "" {
			firstToken = session.AccessToken
		} else {
			caller.call(t, "DELETE", "/me", firstToken, nil).want(t, http.StatusForbidden, "forbidden")
			select {
			case <-deletion:
				t.Fatal("foreign token reached callback")
			default:
			}
		}
		owner := iam.UserSubject(user.ID)
		group, err := view.Groups().Create(t.Context(), iam.NewGroup{Persona: persona, Owner: &owner})
		noError(t, err)
		client, err := view.OAuth().CreateClient(t.Context(), iam.SystemIdentity(), iam.GroupByID(group.ID), iam.NewOAuthClient{ClientName: "Callback", RedirectURIs: []string{"https://client.example/callback"}, TokenEndpointAuthMethod: iam.OAuthClientSecretBasic, Scope: "openid"})
		noError(t, err)
		as := authtest.Attach(t, f.auth, front)
		as.AuthorizeAs(t, session, authtest.CodeFlow{ClientID: client.ClientID, ClientSecret: *client.ClientSecret, RedirectURI: "https://client.example/callback", Scopes: []string{"openid"}, Consent: true})
		caller.call(t, "DELETE", "/me/oauth-consents/"+client.ClientID, session.AccessToken, nil).want(t, http.StatusConflict, "consent_revocation_refused")
		var got observed
		select {
		case got = <-consent:
		default:
			t.Fatal("consent HTTP refusal did not invoke the host callback")
		}
		if !got.present || got.tenant != tenant || got.user != user.ID || got.client != client.ClientID {
			t.Fatalf("consent callback target: %+v, want tenant%s user%s", got, tenant, user.ID)
		}
		caller.call(t, "DELETE", "/me", session.AccessToken, nil).want(t, http.StatusConflict, "deletion_refused")
		select {
		case got = <-deletion:
		default:
			t.Fatal("deletion HTTP refusal did not invoke the host callback")
		}
		if !got.present || got.tenant != tenant || got.user != user.ID {
			t.Fatalf("deletion callback target: %+v, want tenant%s user%s", got, tenant, user.ID)
		}
		retained, err := view.Users().Get(t.Context(), iam.UserByID(user.ID))
		noError(t, err)
		if retained.DeletedAt != nil {
			t.Fatal("refused deletion changed the account")
		}
		kept, err := view.OAuth().Consents(t.Context(), user.ID)
		noError(t, err)
		if len(kept) != 1 || kept[0].ClientID != client.ClientID {
			t.Fatal("refused revocation changed consent")
		}
	}
}

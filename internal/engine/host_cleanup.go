package engine

import (
	"context"
	"time"

	"github.com/open-rails/authkit/internal/db"
)

// terminalRetention keeps revoked/expired keys and invitations available for
// host inspection for 90 days. Live credentials have no cleanup deadline.
const terminalRetention = 90 * 24 * time.Hour

// sessionsGCBatchSize bounds one dead-session DELETE (#325): never an
// unbounded statement, same rule as session_events (#245).
const sessionsGCBatchSize int64 = 5000

// cleanupMaxBatches bounds per-tick work for each table sweep so one
// maintenance tick catches up on backlogs without holding a worker forever.
const cleanupMaxBatches = 10

func runCleanupBatches(batchSize int64, fn func() (int64, error)) error {
	for range cleanupMaxBatches {
		n, err := fn()
		if err != nil || n < batchSize {
			return err
		}
	}
	return nil
}

// gcDeadSessions removes revoked/expired refresh sessions (history cascades)
// in bounded batches until a short batch; it reports the batches issued.
func (s *Engine) gcDeadSessions(ctx context.Context, batchSize int64) (int, error) {
	batches := 0
	for {
		n, err := s.q.SessionsDeleteRevokedOrExpiredBatch(ctx, batchSize)
		if err != nil {
			return batches, err
		}
		batches++
		if n < batchSize {
			return batches, nil
		}
	}
}

// cleanupExpiredAuthState is the periodic maintenance sweep: expired
// ephemeral rows (codes, ceremonies, counters), revoked/expired refresh
// sessions and their consumed-token history, terminal keys/invites (retained
// terminalRetention after their first terminal event), session-event
// history past the session-event retention (365 days) (#245) and account
// activity past its retention (400 days).
func (s *Engine) cleanupExpiredAuthState(ctx context.Context) error {
	if err := s.requirePG(); err != nil {
		return err
	}
	if _, err := s.purgeExpiredEphemeral(ctx); err != nil {
		return err
	}

	if _, err := s.gcDeadSessions(ctx, sessionsGCBatchSize); err != nil {
		return err
	}

	// Bounded alias batches per maintenance tick. Request-time expiry is the
	// authority regardless of whether this best-effort storage cleanup has run.
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.q.NameClaimsDeleteExpired(ctx, s.namingNow())
	}); err != nil {
		return err
	}

	cutoff := time.Now().UTC().Add(-terminalRetention)
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.gcTerminalAccountDeletions(ctx, cutoff, sessionsGCBatchSize)
	}); err != nil {
		return err
	}
	// Bounded batches per table; each locks only its batch (SKIP LOCKED), so
	// another worker can make progress without waiting.
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.q.InviteLinksDeleteExpiredBatch(ctx, db.InviteLinksDeleteExpiredBatchParams{Cutoff: cutoff, BatchSize: sessionsGCBatchSize})
	}); err != nil {
		return err
	}
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.q.AccountInvitesDeleteExpiredBatch(ctx, db.AccountInvitesDeleteExpiredBatchParams{Cutoff: cutoff, BatchSize: sessionsGCBatchSize})
	}); err != nil {
		return err
	}
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.q.APIKeysDeleteExpiredBatch(ctx, db.APIKeysDeleteExpiredBatchParams{Cutoff: cutoff, BatchSize: sessionsGCBatchSize})
	}); err != nil {
		return err
	}
	if err := runCleanupBatches(sessionsGCBatchSize, func() (int64, error) {
		return s.q.PersonalTokensDeleteExpiredBatch(ctx, db.PersonalTokensDeleteExpiredBatchParams{Cutoff: cutoff, BatchSize: sessionsGCBatchSize})
	}); err != nil {
		return err
	}
	if err := s.pruneSessionEvents(ctx); err != nil {
		return err
	}
	if err := s.pruneUserActivity(ctx); err != nil {
		return err
	}
	return s.pruneEventLog(ctx)
}

// Lifecycle history shares the existing private 90-day terminal retention.
// Pending callbacks and active generations are never eligible. One bounded
// batch per maintenance tick deletes completed receipts through their FK;
// old River retries safely no-op when the generation or receipt is absent.
func (s *Engine) gcTerminalAccountDeletions(ctx context.Context, cutoff time.Time, batchSize int64) (int64, error) {
	return s.q.AccountDeletionsDeleteTerminalBatch(ctx, db.AccountDeletionsDeleteTerminalBatchParams{Cutoff: cutoff, BatchSize: batchSize})
}

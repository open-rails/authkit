package engine

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
)

// The users overview. Days are UTC dates. An account is active on a day it
// makes an authenticated request, signs in or refreshes a session: its first
// writes one user_activity_days row, and the process remembers it, so the
// rest of that day cost nothing. Each replica writes at most once per account
// per day; the insert is idempotent.

const oneDay = 24 * time.Hour

// activityRetention keeps user_activity_days 400 days.
const activityRetention = iam.UserMetricsMaxDays * oneDay

const activityPruneBatchSize int64 = 5000

// maxActivitySeen caps the intra-day in-process deduplication set so bot churn
// cannot grow process memory unbounded within one UTC day. Past the cap,
// additional accounts still write idempotently to user_activity_days.
const maxActivitySeen = 250_000

// activitySeen is the accounts this process recorded active on one UTC day.
type activitySeen struct {
	mu   sync.RWMutex
	day  time.Time
	seen map[string]struct{}
	cap  int
}

func (a *activitySeen) limit() int {
	if a.cap > 0 {
		return a.cap
	}
	return maxActivitySeen
}

func (a *activitySeen) has(day time.Time, userID string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.seen[userID]
	return ok && a.day.Equal(day)
}

// add remembers userID on day; a later day starts a new set, an earlier one
// (a write that straddled midnight) is not kept.
func (a *activitySeen) add(day time.Time, userID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if day.After(a.day) {
		a.day, a.seen = day, map[string]struct{}{}
	}
	if day.Equal(a.day) && len(a.seen) < a.limit() {
		a.seen[userID] = struct{}{}
	}
}

func utcDate(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func pgDate(t time.Time) pgtype.Date { return pgtype.Date{Time: t, Valid: true} }

// markActive records userID active today, once per process and day. A
// failure is logged, never the request's: the next request tries again.
func (s *Engine) markActive(ctx context.Context, userID string) {
	if s.pg == nil {
		return
	}
	today := utcDate(s.nowTime())
	if s.activity.has(today, userID) {
		return
	}
	if err := s.q.UserActivityMark(ctx, db.UserActivityMarkParams{Day: pgDate(today), UserID: userID}); err != nil {
		s.log.WarnContext(ctx, "authkit: recording account activity failed", "user_id", userID, "error", err)
		return
	}
	s.activity.add(today, userID)
}

// pruneUserActivity deletes the activity past its retention, in bounded
// batches until a short one.
func (s *Engine) pruneUserActivity(ctx context.Context) error {
	cutoff := pgDate(utcDate(s.nowTime()).Add(-activityRetention))
	for {
		n, err := s.q.UserActivityPruneBatch(ctx, db.UserActivityPruneBatchParams{Cutoff: cutoff, BatchSize: activityPruneBatchSize})
		if err != nil || n < activityPruneBatchSize {
			return err
		}
	}
}

// UserMetrics reports the tenant's accounts by UTC day.
func (s *Engine) UserMetrics(ctx context.Context, q iam.UserMetricsQuery) (iam.UserMetrics, error) {
	tenant, err := s.tenantID(ctx)
	if err != nil {
		return iam.UserMetrics{}, err
	}
	if err := s.requirePG(); err != nil {
		return iam.UserMetrics{}, err
	}
	last := utcDate(s.nowTime())
	if !q.To.IsZero() {
		last = utcDate(q.To)
	}
	first := last.AddDate(0, 0, -29)
	if !q.From.IsZero() {
		first = utcDate(q.From)
	}
	n := int(last.Sub(first)/oneDay) + 1
	if n < 1 || n > iam.UserMetricsMaxDays {
		return iam.UserMetrics{}, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("from"))
	}
	out := iam.UserMetrics{Days: make([]iam.UserDay, n)}
	for i := range out.Days {
		out.Days[i].Date = first.AddDate(0, 0, i).Format(time.DateOnly)
	}
	at := func(d pgtype.Date) *iam.UserDay {
		if i := int(utcDate(d.Time).Sub(first) / oneDay); d.Valid && i >= 0 && i < n {
			return &out.Days[i]
		}
		return nil
	}
	id, since, until := tenant.String(), first, last.Add(oneDay)
	rq := s.readQueries()
	active, err := rq.UserMetricsActive(ctx, db.UserMetricsActiveParams{TenantID: id, First: pgDate(first), Last: pgDate(last)})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	for _, r := range active {
		if d := at(r.Day); d != nil {
			d.Active = r.Accounts
		}
	}
	registered, err := rq.UserMetricsRegistered(ctx, db.UserMetricsRegisteredParams{TenantID: id, Since: since, Until: until})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	for _, r := range registered {
		if d := at(r.Day); d != nil {
			d.Registered = r.Accounts
		}
	}
	imported, err := rq.UserMetricsImported(ctx, db.UserMetricsImportedParams{TenantID: id, Since: since, Until: until})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	for _, r := range imported {
		if d := at(r.Day); d != nil {
			d.Imported = r.Accounts
		}
	}
	signedIn, err := rq.UserMetricsSignedIn(ctx, db.UserMetricsSignedInParams{TenantID: id, Since: since, Until: until})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	for _, r := range signedIn {
		if d := at(r.Day); d != nil {
			d.SignedIn = r.Accounts
		}
	}
	week, err := rq.UserMetricsActiveWindow(ctx, db.UserMetricsActiveWindowParams{TenantID: id, First: pgDate(last.AddDate(0, 0, -6)), Last: pgDate(last)})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	month, err := rq.UserMetricsActiveWindow(ctx, db.UserMetricsActiveWindowParams{TenantID: id, First: pgDate(last.AddDate(0, 0, -29)), Last: pgDate(last)})
	if err != nil {
		return iam.UserMetrics{}, err
	}
	out.WeeklyActive, out.MonthlyActive = week.Accounts, month.Accounts
	if month.Accounts > 0 {
		out.Stickiness = math.Round(float64(month.AccountDays)/30/float64(month.Accounts)*1e4) / 1e4
	}
	return out, nil
}

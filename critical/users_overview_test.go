package critical_test

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/testclock"
)

func utcDate(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// on is the figures of date in m.
func on(t *testing.T, m iam.UserMetrics, date time.Time) iam.UserDay {
	t.Helper()
	for _, d := range m.Days {
		if d.Date == date.Format(time.DateOnly) {
			return d
		}
	}
	t.Fatalf("no figures for %s in %+v", date.Format(time.DateOnly), m.Days)
	return iam.UserDay{}
}

func (f *fixture) metrics(t *testing.T, from, to time.Time) iam.UserMetrics {
	t.Helper()
	m, err := f.auth.Users().Metrics(t.Context(), iam.UserMetricsQuery{From: from, To: to})
	noError(t, err)
	return m
}

// marks counts the activity writes among statements.
func marks(sent []string) int {
	n := 0
	for _, name := range sent {
		if name == "UserActivityMark" {
			n++
		}
	}
	return n
}

// The users overview: registrations and the accounts active each UTC day.
func TestCriticalUsersOverview(t *testing.T) {
	t.Parallel()

	t.Run("AK-J52-C01_an_account_active_on_two_days_counts_once_on_each", func(t *testing.T) {
		f, log := newTracedFixture(t)
		clock := testclock.Wall()
		testclock.Use(f.auth, clock.Now)
		first := utcDate(clock.Now())
		second := first.AddDate(0, 0, 1)
		a, b := f.user(t), f.user(t)
		f.user(t) // registered, never active
		ta, tb := f.signIn(t, a), f.signIn(t, b)
		claims, err := verifyToken(t, f.auth, ta.AccessToken)
		noError(t, err)

		// Signing in recorded a: the day's requests write nothing more.
		for range 3 {
			sent := log.during(t.Context(), func(ctx context.Context) { noError(t, f.auth.CheckSession(ctx, claims)) })
			if n := marks(sent); n != 0 {
				t.Fatalf("a request after the day's sign-in wrote activity %d times: %v", n, sent)
			}
		}
		f.call(t, "GET", "/me", ta.AccessToken, nil).want(t, http.StatusOK, "")

		// The next day: the first request writes once, the rest nothing.
		clock.Advance(24 * time.Hour)
		if sent := log.during(t.Context(), func(ctx context.Context) { noError(t, f.auth.CheckSession(ctx, claims)) }); marks(sent) != 1 {
			t.Fatalf("the day's first request wrote activity %d times, want once: %v", marks(sent), sent)
		}
		for range 3 {
			if sent := log.during(t.Context(), func(ctx context.Context) { noError(t, f.auth.CheckSession(ctx, claims)) }); marks(sent) != 0 {
				t.Fatalf("a later request of the day wrote activity: %v", sent)
			}
		}
		// Another replica records it too, and nothing counts twice.
		replica := authtest.Replica(t, f.auth)
		testclock.Use(replica, clock.Now)
		noError(t, replica.CheckSession(t.Context(), claims))
		noError(t, replica.CheckSession(t.Context(), claims))
		// b only refreshes its session that day.
		f.call(t, "POST", "/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": *tb.RefreshToken}).want(t, http.StatusOK, "")

		m := f.metrics(t, first, second)
		if len(m.Days) != 2 {
			t.Fatalf("%d days, want 2: %+v", len(m.Days), m.Days)
		}
		if d := on(t, m, first); d.Active != 2 || d.SignedIn != 2 {
			t.Errorf("first day active %d signed in %d, want 2 and 2", d.Active, d.SignedIn)
		}
		if d := on(t, m, second); d.Active != 2 || d.SignedIn != 0 {
			t.Errorf("second day active %d signed in %d, want 2 and 0", d.Active, d.SignedIn)
		}
		if m.WeeklyActive != 2 || m.MonthlyActive != 2 || m.Stickiness != 0.0667 {
			t.Errorf("weekly %d, monthly %d, stickiness %v; want 2, 2 and 0.0667 (4 account-days / 30 / 2)", m.WeeklyActive, m.MonthlyActive, m.Stickiness)
		}
	})

	t.Run("AK-J52-C02_imported_accounts_are_counted_apart_from_registrations", func(t *testing.T) {
		f := newFixture(t)
		today := utcDate(time.Now())
		from := today.AddDate(0, 0, -2)
		native := f.user(t)
		before := f.metrics(t, from, today)
		if on(t, before, today).Registered < 1 {
			t.Fatal("a registration today was not counted")
		}

		// Imported today: one with no creation time, one created two days
		// ago at its source, one created an hour ago; and a merge onto the
		// native account, which stays a registration.
		legacy, recent := today.AddDate(0, 0, -2).Add(3*time.Hour), time.Now().Add(-time.Hour)
		rows := f.importRows(t, false,
			iam.ImportUser{Username: "importedunknown"},
			iam.ImportUser{Username: "importedlegacy", CreatedAt: &legacy},
			iam.ImportUser{Username: "importedrecent", CreatedAt: &recent})
		for _, r := range rows {
			wantRow(t, r, iam.ImportInserted, "")
		}
		merged := f.importRows(t, true, iam.ImportUser{ID: native.ID, Username: native.Username, PublicMetadata: map[string]any{"source": "legacy"}})
		wantRow(t, merged[0], iam.ImportMerged, "")

		after := f.metrics(t, from, today)
		for i, d := range after.Days {
			was := before.Days[i]
			if d.Registered != was.Registered {
				t.Errorf("%s: registrations %d after the import, %d before", d.Date, d.Registered, was.Registered)
			}
			imported := int64(0)
			if d.Date == today.Format(time.DateOnly) {
				imported = 3
			}
			if d.Imported-was.Imported != imported {
				t.Errorf("%s: %d imported, want %d", d.Date, d.Imported-was.Imported, imported)
			}
		}
	})

	t.Run("AK-J52-C03_the_admin_api_answers_the_daily_series", func(t *testing.T) {
		f := newFixture(t)
		today := utcDate(time.Now())
		staff, member := f.user(t), f.user(t)
		_, err := f.auth.Groups().SetRole(t.Context(), iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(staff.ID), f.rootReader)
		noError(t, err)
		session := f.signIn(t, staff)
		f.signIn(t, member)
		f.importRows(t, false, iam.ImportUser{Username: "importedseries"})

		// An explicit range: every date once, in order, with what the Go API says.
		from := today.AddDate(0, 0, -9)
		r := f.call(t, "GET", "/admin/metrics/users?from="+from.Format(time.DateOnly)+"&to="+today.Format(time.DateOnly), session.AccessToken, nil)
		r.want(t, http.StatusOK, "")
		var got iam.UserMetrics
		decode(t, r.body, &got)
		if len(got.Days) != 10 {
			t.Fatalf("%d days from %s to today, want 10", len(got.Days), from.Format(time.DateOnly))
		}
		for i, d := range got.Days {
			if want := from.AddDate(0, 0, i).Format(time.DateOnly); d.Date != want {
				t.Fatalf("day %d is %s, want %s", i, d.Date, want)
			}
		}
		if d := on(t, got, today); d.Registered != 2 || d.Imported != 1 || d.Active != 2 || d.SignedIn != 2 {
			t.Errorf("today = %+v, want 2 registered, 1 imported, 2 active, 2 signed in", d)
		}
		if got.WeeklyActive != 2 || got.MonthlyActive != 2 {
			t.Errorf("weekly %d monthly %d, want 2 and 2", got.WeeklyActive, got.MonthlyActive)
		}
		if want := f.metrics(t, from, today); !slices.Equal(got.Days, want.Days) || got.Stickiness != want.Stickiness {
			t.Errorf("HTTP %+v, Go API %+v", got, want)
		}

		// No range: the 30 days ending today.
		r = f.call(t, "GET", "/admin/metrics/users", session.AccessToken, nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &got)
		if len(got.Days) != 30 || got.Days[29].Date != today.Format(time.DateOnly) {
			t.Errorf("the default range is %d days to %s, want 30 to today", len(got.Days), got.Days[len(got.Days)-1].Date)
		}

		// Refusals: a reversed or too long range, a malformed date, no permission.
		for _, query := range []string{
			"?from=" + today.Format(time.DateOnly) + "&to=" + today.AddDate(0, 0, -1).Format(time.DateOnly),
			"?from=" + today.AddDate(0, 0, -iam.UserMetricsMaxDays).Format(time.DateOnly) + "&to=" + today.Format(time.DateOnly),
			"?to=yesterday",
		} {
			f.call(t, "GET", "/admin/metrics/users"+query, session.AccessToken, nil).expect(t, http.StatusBadRequest, "invalid_request")
		}
		f.call(t, "GET", "/admin/metrics/users?from="+today.AddDate(0, 0, 1-iam.UserMetricsMaxDays).Format(time.DateOnly), session.AccessToken, nil).expect(t, http.StatusOK, "")
		other := f.signIn(t, f.user(t))
		f.call(t, "GET", "/admin/metrics/users", other.AccessToken, nil).expect(t, http.StatusForbidden, "forbidden")
	})

	t.Run("AK-J52-C04_activity_is_kept_400_days_and_goes_with_its_account", func(t *testing.T) {
		f := newFixture(t)
		fleet := f.startFleet(t)
		today := utcDate(time.Now())
		old, edge, gone, kept := f.user(t), f.user(t), f.user(t), f.user(t)
		for _, u := range []authtest.User{old, edge, gone, kept} {
			f.signIn(t, u)
		}
		// Age two accounts' activity: one past the retention, one at its edge.
		expired, boundary := today.AddDate(0, 0, -401), today.AddDate(0, 0, -400)
		for _, aged := range []struct {
			id  string
			day time.Time
		}{{old.ID, expired}, {edge.ID, boundary}} {
			tag, err := f.pool.Exec(t.Context(), "UPDATE "+pgx.Identifier{f.schema, "user_activity_days"}.Sanitize()+" SET day=$1 WHERE user_id=$2", aged.day, aged.id)
			noError(t, err)
			if tag.RowsAffected() != 1 {
				t.Fatalf("%s had %d activity rows, want 1", aged.id, tag.RowsAffected())
			}
		}
		span := func() iam.UserMetrics { return f.metrics(t, expired, expired.AddDate(0, 0, iam.UserMetricsMaxDays-1)) }
		if m := span(); on(t, m, expired).Active != 1 || on(t, m, boundary).Active != 1 {
			t.Fatal("the aged activity is not counted on its days")
		}
		if on(t, f.metrics(t, today, today), today).Active != 2 {
			t.Fatal("today's active accounts are not the two left on it")
		}

		// Purging an account takes its activity.
		rows, err := f.auth.Users().Purge(t.Context(), []string{gone.ID})
		goodBatch(t, rows, err)
		f.purged(t, gone.ID)
		if got := on(t, f.metrics(t, today, today), today).Active; got != 1 {
			t.Errorf("today's active accounts after a purge = %d, want 1", got)
		}

		// The sweep deletes the day past retention and keeps its edge.
		f.retrySweep(t, fleet, "authkit_cleanup_expired_auth_state", "")
		m := span()
		if got := on(t, m, expired).Active; got != 0 {
			t.Errorf("activity 401 days old survived the sweep: %d", got)
		}
		if got := on(t, m, boundary).Active; got != 1 {
			t.Errorf("activity 400 days old was swept: %d left", got)
		}
	})
}

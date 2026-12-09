package critical_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/naming"
)

// Operators list the names AuthKit reserves and release them, with a reason
// the event log keeps; an account's own name is never released.
func TestCriticalReleaseNames(t *testing.T) {
	t.Parallel()
	type reserved struct {
		f                                *fixture
		s                                string
		live, former, deleted, purged    iam.User
		formerName, purgedName, pendName string
	}
	// reservations makes one name of every hold, and a live account.
	reservations := func(t *testing.T) reserved {
		t.Helper()
		f := newFixture(t)
		f.startFleet(t)
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		r := reserved{f: f, s: hex.EncodeToString(b)}
		create := func(name string) iam.User {
			u, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: strings.ToLower(name) + "@example.com", Username: name})
			noError(t, err)
			return u
		}
		r.live = create("Live_" + r.s)
		r.formerName = "Former_" + r.s
		r.former = create(r.formerName)
		later := "Later_" + r.s
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), r.former.ID, iam.UserUpdate{Username: &later})
		noError(t, err)
		r.deleted = create("Gone_" + r.s)
		rs, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{r.deleted.ID})
		goodBatch(t, rs, err)
		r.purgedName = "Purged_" + r.s
		r.purged = create(r.purgedName)
		rs, err = f.auth.Users().Purge(t.Context(), []string{r.purged.ID})
		goodBatch(t, rs, err)
		f.purged(t, r.purged.ID)
		r.pendName = "Pending_" + r.s
		f.register(t, "pending-"+r.s+"@example.com", r.pendName).want(t, http.StatusAccepted, "")
		return r
	}
	list := func(t *testing.T, f *fixture, q iam.NameReservationQuery) []iam.NameReservation {
		t.Helper()
		var out []iam.NameReservation
		for page, err := range iam.All(func(p iam.PageRequest) (iam.ListPage[iam.NameReservation], error) {
			q.Page = iam.PageRequest{Cursor: p.Cursor, Limit: 1}
			return f.auth.Users().NameReservations(t.Context(), q)
		}) {
			noError(t, err)
			out = append(out, page)
		}
		return out
	}
	holdsOf := func(rs []iam.NameReservation) map[string]iam.NameHold {
		out := map[string]iam.NameHold{}
		for _, r := range rs {
			out[r.Name] = r.Hold
		}
		return out
	}
	taken := func(t *testing.T, f *fixture, name string, want bool) {
		t.Helper()
		err := f.auth.Users().CheckUsername(t.Context(), name)
		if errors.Is(err, iam.ErrUsernameInUse) != want || !want && err != nil {
			t.Fatalf("CheckUsername(%q) = %v, want taken %v", name, err, want)
		}
	}
	operator := func(t *testing.T, f *fixture, role iam.Role) (iam.User, string) {
		t.Helper()
		u := f.user(t)
		_, err := f.auth.Groups().SetRole(t.Context(), iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(u.ID), role)
		noError(t, err)
		return u.User, f.signIn(t, u).AccessToken
	}

	t.Run("AK-J56-C01_reserved_names_are_listed_by_name_and_hold_with_their_expiry", func(t *testing.T) {
		r := reservations(t)
		f := r.f
		all := list(t, f, iam.NameReservationQuery{})
		want := map[string]iam.NameHold{r.formerName: iam.NameHoldFormer, "Gone_" + r.s: iam.NameHoldDeleted, r.purgedName: iam.NameHoldPurged, r.pendName: iam.NameHoldPending}
		if got := holdsOf(all); len(got) != len(want) {
			t.Fatalf("listed %+v, want %v", all, want)
		} else {
			for name, hold := range want {
				if got[name] != hold {
					t.Fatalf("listed %+v, want %v", all, want)
				}
			}
		}
		if !slices.IsSortedFunc(all, func(a, b iam.NameReservation) int { return strings.Compare(naming.Key(a.Name), naming.Key(b.Name)) }) {
			t.Fatalf("not listed by key: %+v", all)
		}
		// A former name frees 90 days after the rename, a deleted or purged
		// account's 90 days after its deletion (all just now), a pending
		// sign-up's when its code expires.
		in90 := func(at *time.Time) bool {
			return at != nil && at.Sub(time.Now().Add(90*24*time.Hour)).Abs() < time.Hour
		}
		for _, res := range all {
			owner := map[iam.NameHold]string{iam.NameHoldFormer: r.former.ID, iam.NameHoldDeleted: r.deleted.ID, iam.NameHoldPurged: r.purged.ID}[res.Hold]
			switch {
			case res.Hold == iam.NameHoldPending:
				if res.ExpiresAt == nil || !res.ExpiresAt.After(time.Now()) || res.ExpiresAt.After(time.Now().Add(time.Hour)) {
					t.Fatalf("the pending sign-up's name is listed as %+v", res)
				}
			case res.OwnerID != owner || !in90(res.ExpiresAt):
				t.Fatalf("the %s name is listed as %+v", res.Hold, res)
			}
		}
		// Filters: holds, and one name by key (a lookalike finds it).
		if got := list(t, f, iam.NameReservationQuery{Holds: []iam.NameHold{iam.NameHoldPurged, iam.NameHoldPending}}); len(got) != 2 || holdsOf(got)[r.purgedName] != iam.NameHoldPurged || holdsOf(got)[r.pendName] != iam.NameHoldPending {
			t.Fatalf("purged and pending listed %+v", got)
		}
		if got := list(t, f, iam.NameReservationQuery{Name: "FORMER_" + r.s}); len(got) != 1 || got[0].Name != r.formerName {
			t.Fatalf("a former name by a lookalike listed %+v", got)
		}
		if got := list(t, f, iam.NameReservationQuery{Name: "Live_" + r.s}); len(got) != 0 {
			t.Fatalf("an account's current name listed %+v", got)
		}
		if _, err := f.auth.Users().NameReservations(t.Context(), iam.NameReservationQuery{Holds: []iam.NameHold{iam.NameHoldCurrent}}); err == nil {
			t.Fatal("current names were listed")
		} else if e, ok := iam.AsError(err); !ok || e.Code() != "invalid_request" || e.Param() != "holds" {
			t.Fatalf("listing current names answered %v", err)
		}
		// Over HTTP, under root:users:read.
		_, reader := operator(t, f, f.rootReader)
		resp := f.call(t, "GET", "/admin/usernames/reservations?hold=purged&hold=pending", reader, nil)
		resp.want(t, http.StatusOK, "")
		var page struct {
			Data []iam.NameReservation `json:"data"`
		}
		decode(t, resp.body, &page)
		if len(page.Data) != 2 || holdsOf(page.Data)[r.purgedName] != iam.NameHoldPurged {
			t.Fatalf("GET /admin/usernames/reservations answered %s", resp.body)
		}
		f.call(t, "GET", "/admin/usernames/reservations?name="+url.QueryEscape(r.formerName), reader, nil).want(t, http.StatusOK, "")
		f.call(t, "GET", "/admin/usernames/reservations", f.signIn(t, f.user(t)).AccessToken, nil).want(t, http.StatusForbidden, "")
	})

	t.Run("AK-J56-C02_a_release_with_a_reason_frees_the_name_at_once_and_is_recorded", func(t *testing.T) {
		r := reservations(t)
		f := r.f
		owner, token := operator(t, f, iam.RootPersona().OwnerRole())
		release := func(body map[string]any) iam.NameReleaseResult {
			t.Helper()
			resp := f.call(t, "POST", "/admin/usernames/reservations/release", token, body)
			resp.want(t, http.StatusOK, "")
			var out iam.NameReleaseResult
			decode(t, resp.body, &out)
			return out
		}
		f.call(t, "POST", "/admin/usernames/reservations/release", token, map[string]any{"holds": []string{"purged"}}).want(t, http.StatusBadRequest, "missing_reason")
		f.call(t, "POST", "/admin/usernames/reservations/release", token, map[string]any{"reason": "nothing named"}).want(t, http.StatusBadRequest, "invalid_request")
		// A dry run answers what a release would free and frees nothing.
		dry := release(map[string]any{"holds": []string{"purged"}, "reason": "ghost reservations", "dry_run": true})
		if !dry.DryRun || len(dry.Released) != 1 || dry.Released[0].Name != r.purgedName || dry.Released[0].Hold != iam.NameHoldPurged {
			t.Fatalf("the dry run answered %+v", dry)
		}
		taken(t, f, r.purgedName, true)
		// One name, with a reason: claimable at once.
		done := release(map[string]any{"name": r.purgedName, "reason": "support ticket 42"})
		if done.DryRun || len(done.Released) != 1 || done.Released[0].Name != r.purgedName {
			t.Fatalf("the release answered %+v", done)
		}
		taken(t, f, r.purgedName, false)
		claimer, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: "claimer-" + r.s + "@example.com", Username: r.purgedName})
		noError(t, err)
		if claimer.Username != r.purgedName {
			t.Fatalf("the released name went to %q", claimer.Username)
		}
		page, err := f.auth.Events().List(t.Context(), iam.EventQuery{Types: []string{string(iam.EventUsernameReleased)}, Limit: 100})
		noError(t, err)
		if len(page.Events) != 1 {
			t.Fatalf("recorded %d releases, want one: %+v", len(page.Events), page.Events)
		}
		if e := page.Events[0]; e.Previous != r.purgedName || e.Reason != "support ticket 42" || e.UserID != r.purged.ID || e.SubjectID != owner.ID {
			t.Fatalf("the release was recorded as %+v", e)
		}
		// In bulk through Go: the former name stops forwarding, the pending
		// sign-up's name is free; a rerun has nothing left to release.
		got, err := f.auth.Users().ReleaseNames(t.Context(), iam.SystemIdentity(), iam.NameRelease{Holds: []iam.NameHold{iam.NameHoldFormer, iam.NameHoldPending}, Reason: "cleanup"})
		noError(t, err)
		if holds := holdsOf(got.Released); len(holds) != 2 || holds[r.formerName] != iam.NameHoldFormer || holds[r.pendName] != iam.NameHoldPending {
			t.Fatalf("the bulk release answered %+v", got)
		}
		taken(t, f, r.formerName, false)
		taken(t, f, r.pendName, false)
		if _, err := f.auth.Users().ResolveUsername(t.Context(), r.formerName); !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatalf("a released former name still resolves: %v", err)
		}
		again, err := f.auth.Users().ReleaseNames(t.Context(), iam.SystemIdentity(), iam.NameRelease{Holds: []iam.NameHold{iam.NameHoldFormer, iam.NameHoldPending, iam.NameHoldPurged}, Reason: "cleanup"})
		noError(t, err)
		if len(again.Released) != 0 {
			t.Fatalf("a rerun released %+v", again)
		}
		if left := list(t, f, iam.NameReservationQuery{}); len(left) != 1 || left[0].Hold != iam.NameHoldDeleted {
			t.Fatalf("left reserved: %+v", left)
		}
	})

	t.Run("AK-J56-C03_an_accounts_name_is_never_released", func(t *testing.T) {
		r := reservations(t)
		f := r.f
		_, token := operator(t, f, iam.RootPersona().OwnerRole())
		for _, name := range []string{"Live_" + r.s, "LIVE_" + r.s, "Gone_" + r.s} {
			f.call(t, "POST", "/admin/usernames/reservations/release", token, map[string]any{"name": name, "reason": "takeover"}).want(t, http.StatusConflict, "name_held_by_account")
			if _, err := f.auth.Users().ReleaseNames(t.Context(), iam.SystemIdentity(), iam.NameRelease{Name: name, Reason: "takeover"}); !errors.Is(err, iam.ErrNameHeldByAccount) {
				t.Fatalf("releasing %q answered %v", name, err)
			}
		}
		f.call(t, "POST", "/admin/usernames/reservations/release", token, map[string]any{"holds": []string{"deleted"}, "reason": "takeover"}).want(t, http.StatusBadRequest, "invalid_request")
		// Releasing needs root:users:delete, checked before the request.
		_, reader := operator(t, f, f.rootReader)
		f.call(t, "POST", "/admin/usernames/reservations/release", reader, map[string]any{"holds": []string{"purged"}, "reason": "cleanup"}).want(t, http.StatusForbidden, "insufficient_authority")
		f.call(t, "POST", "/admin/usernames/reservations/release", reader, map[string]any{}).want(t, http.StatusForbidden, "insufficient_authority")
		taken(t, f, "Live_"+r.s, true)
		taken(t, f, "Gone_"+r.s, true)
		taken(t, f, r.purgedName, true)
		u, err := f.auth.Users().Get(t.Context(), iam.UserByID(r.live.ID))
		noError(t, err)
		if u.Username != "Live_"+r.s {
			t.Fatalf("the live account is named %q", u.Username)
		}
		page, err := f.auth.Events().List(t.Context(), iam.EventQuery{Types: []string{string(iam.EventUsernameReleased)}, Limit: 100})
		noError(t, err)
		if len(page.Events) != 0 {
			t.Fatalf("a refused release was recorded: %+v", page.Events)
		}
	})
}

package critical_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
)

// importRows imports rows and returns each row's outcome, in order.
func (f *fixture) importRows(t *testing.T, merge bool, rows ...iam.ImportUser) []iam.ImportRow {
	t.Helper()
	o := iam.ImportOptions{}
	if merge {
		o.OnConflict = iam.ImportMerge
	}
	res, err := f.auth.Imports().Users(t.Context(), rows, o)
	noError(t, err)
	return res.Rows
}

// wantRow fails unless row has status and, when given, reason.
func wantRow(t *testing.T, row iam.ImportRow, status iam.ImportStatus, reason iam.ImportReason) {
	t.Helper()
	if row.Status != status || row.Reason != reason {
		t.Fatalf("import row %d = %s %q, want %s %q", row.Index, row.Status, row.Reason, status, reason)
	}
}

// createdOrder lists the live accounts by creation time one per page, so
// every keyset step is taken.
func (f *fixture) createdOrder(t *testing.T, desc bool) []string {
	t.Helper()
	var ids []string
	cursor := ""
	for range 100 {
		page, err := f.auth.Users().List(t.Context(), iam.UserQuery{Sort: iam.UserSortCreatedAt, Desc: desc, Page: iam.PageRequest{Limit: 1, Cursor: cursor}})
		noError(t, err)
		for _, e := range page.Items {
			ids = append(ids, e.ID)
		}
		if cursor = page.Next; cursor == "" {
			return ids
		}
	}
	t.Fatal("the creation-time listing never ended")
	return nil
}

// userEvent is the one event of kind for userID.
func (f *fixture) userEvent(t *testing.T, kind iam.EventKind, userID string) iam.Event {
	t.Helper()
	page, err := f.auth.Events().List(t.Context(), iam.EventQuery{Limit: 500, Types: []string{string(kind)}})
	noError(t, err)
	var found []iam.Event
	for _, e := range page.Events {
		if e.UserID == userID {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s events for %s, want one", len(found), kind, userID)
	}
	return found[0]
}

// A legacy import carries the source's account facts as they are: an unknown
// creation time stays unknown, and a deletion or ban keeps its own instant on
// a new account and on an existing one.
func TestCriticalLegacyImport(t *testing.T) {
	t.Parallel()
	t.Run("AK-J50-C01_an_unknown_creation_time_stays_unknown_wherever_it_is_read_or_sorted", func(t *testing.T) {
		f := newFixture(t)
		known := time.Date(2016, 3, 1, 12, 0, 0, 0, time.UTC)
		rows := f.importRows(t, false,
			iam.ImportUser{Username: "undated"},
			iam.ImportUser{Username: "undatedtoo"},
			iam.ImportUser{Username: "dated", CreatedAt: &known})
		for _, r := range rows {
			wantRow(t, r, iam.ImportInserted, "")
		}
		undated, undatedToo, dated := rows[0].UserID, rows[1].UserID, rows[2].UserID
		got, err := f.auth.Users().Get(t.Context(), iam.UserByID(undated))
		noError(t, err)
		if got.CreatedAt != nil {
			t.Fatalf("an unknown creation time was stored as %s", got.CreatedAt)
		}
		users, err := f.auth.Users().GetMany(t.Context(), []string{undated, dated})
		noError(t, err)
		if users[undated].CreatedAt != nil || users[dated].CreatedAt == nil || !users[dated].CreatedAt.Equal(known) {
			t.Fatal("Users invented or lost a creation time")
		}
		public, err := f.auth.Users().Public(t.Context(), []string{undated})
		noError(t, err)
		if p := public[undated]; p.Deleted || p.Username != "undated" || p.CreatedAt != nil {
			t.Fatalf("the public projection of an undated account is %+v", p)
		}
		owner, session := f.rootOwner(t)
		if owner.CreatedAt == nil {
			t.Fatal("a native account has no creation time")
		}
		// The wire answers null, publicly and to an administrator.
		var listed struct {
			Data []map[string]json.RawMessage `json:"data"`
		}
		r := f.call(t, "GET", "/users?ids="+undated, "", nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &listed)
		if len(listed.Data) != 1 || string(listed.Data[0]["created_at"]) != "null" {
			t.Fatalf("GET /users answered %s", r.body)
		}
		var entry map[string]json.RawMessage
		r = f.call(t, "GET", "/admin/users/"+undated, session.AccessToken, nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &entry)
		if string(entry["created_at"]) != "null" {
			t.Fatalf("GET /admin/users/{id} answered %s", r.body)
		}
		// Unknown sorts after every known time in both directions, and the
		// keyset pages across it and between unknowns.
		unknown := []string{undated, undatedToo}
		slices.Sort(unknown)
		for _, desc := range []bool{false, true} {
			order := f.createdOrder(t, desc)
			want := []string{dated, owner.ID}
			tail := slices.Clone(unknown)
			if desc {
				slices.Reverse(want)
				slices.Reverse(tail)
			}
			if !slices.Equal(order, append(want, tail...)) {
				t.Fatalf("created_at desc=%v lists %v, want %v then the unknown %v", desc, order, want, tail)
			}
		}
		// A merge without a creation time leaves it unknown, a known one
		// fills it, and a later one leaves the earlier.
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: undated, Username: "undated"})[0], iam.ImportMerged, "")
		if got, err = f.auth.Users().Get(t.Context(), iam.UserByID(undated)); err != nil || got.CreatedAt != nil {
			t.Fatalf("a merge without a creation time dated the account: %v", err)
		}
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: undated, Username: "undated", CreatedAt: &known})[0], iam.ImportMerged, "")
		later := known.Add(time.Hour)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: undated, Username: "undated", CreatedAt: &later})[0], iam.ImportMerged, "")
		if got, err = f.auth.Users().Get(t.Context(), iam.UserByID(undated)); err != nil || got.CreatedAt == nil || !got.CreatedAt.Equal(known) {
			t.Fatalf("merged creation time is %v, want %s: %v", got.CreatedAt, known, err)
		}
		// SCIM's meta.created is the account's creation; unknown, it is absent.
		const secret = "a legacy directory reader's secret"
		sum := sha256.Sum256([]byte(secret))
		as := authtest.NewAuthorizationServer(t, authtest.WithConfig(func(c *authkit.Config) {
			scim := strings.TrimRight(c.Issuer, "/") + "/scim/v2"
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "legacy-reader", SecretSHA256: hex.EncodeToString(sum[:]), GrantTypes: []authkit.OAuthGrantType{authkit.GrantClientCredentials}, Resources: []string{scim}}}
		}))
		res, err := as.Client.Imports().Users(t.Context(), []iam.ImportUser{{Username: "undatedscim"}}, iam.ImportOptions{})
		noError(t, err)
		wantRow(t, res.Rows[0], iam.ImportInserted, "")
		native := authtest.NewUser(t, as.Client)
		tokens := as.ClientCredentials(t, "legacy-reader", secret, as.URL+"/scim/v2", []string{"scim:read"}, nil)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // the test issuer's own certificate
		for id, wantCreated := range map[string]bool{res.Rows[0].UserID: false, native.ID: true} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, as.URL+"/scim/v2/Users/"+id, nil)
			noError(t, err)
			req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
			resp, err := client.Do(req)
			noError(t, err)
			var user struct {
				Meta map[string]json.RawMessage `json:"meta"`
			}
			err = json.NewDecoder(resp.Body).Decode(&user)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || err != nil {
				t.Fatalf("SCIM read of %s: HTTP %d: %v", id, resp.StatusCode, err)
			}
			if _, has := user.Meta["created"]; has != wantCreated {
				t.Fatalf("SCIM meta.created present=%v for %s, want %v", has, id, wantCreated)
			}
		}
	})
	t.Run("AK-J50-C02_a_merge_deletes_a_live_account_as_of_the_sources_instant", func(t *testing.T) {
		var mu sync.Mutex
		purges := map[string]iam.UserDeletion{}
		f := newFixture(t, authtest.WithDeps(func(d *authkit.Deps) {
			d.OnPurge = func(_ context.Context, deletion iam.UserDeletion) error {
				mu.Lock()
				purges[deletion.UserID] = deletion
				mu.Unlock()
				return nil
			}
		}))
		f.startFleet(t)
		pending, due := f.user(t), f.user(t)
		token := f.signIn(t, pending)
		group, owner, _ := f.ownedGroup(t)
		const window = 30 * 24 * time.Hour
		requested := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Microsecond)
		expired := time.Now().UTC().Add(-45 * 24 * time.Hour).Truncate(time.Microsecond)
		// The source's accounts began before their deletions (AK-J50-C05).
		joined := time.Now().UTC().Add(-400 * 24 * time.Hour).Truncate(time.Microsecond)
		rows := f.importRows(t, true,
			iam.ImportUser{ID: pending.ID, Username: pending.Username, CreatedAt: &joined, DeletedAt: &requested},
			iam.ImportUser{ID: due.ID, Username: due.Username, CreatedAt: &joined, DeletedAt: &expired},
			iam.ImportUser{ID: owner.ID, Username: owner.Username, CreatedAt: &joined, DeletedAt: &requested})
		wantRow(t, rows[0], iam.ImportMerged, "")
		wantRow(t, rows[1], iam.ImportMerged, "")
		wantRow(t, rows[2], iam.ImportRejected, iam.ImportLastOwner)
		if _, err := f.auth.Users().Get(t.Context(), iam.UserByID(pending.ID)); !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatalf("a merged deletion left the account live: %v", err)
		}
		got, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(pending.ID))
		noError(t, err)
		if got.DeletedAt == nil || !got.DeletedAt.Equal(requested) {
			t.Fatalf("deleted at %v, want the source's %s", got.DeletedAt, requested)
		}
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("the deleted account's session survived")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": pending.Email, "password": pending.Password}).want(t, http.StatusUnauthorized, "account_disabled")
		if e := f.userEvent(t, iam.EventUserDeleted, pending.ID); !e.OccurredAt.Equal(requested) {
			t.Fatalf("user.deleted occurred at %s, want %s", e.OccurredAt, requested)
		}
		// The window runs from the source's instant: one already over is purged.
		f.purged(t, due.ID)
		mu.Lock()
		record, purgedDue := purges[due.ID]
		_, purgedPending := purges[pending.ID]
		mu.Unlock()
		if !purgedDue || !record.DeletedAt.Equal(expired) || !record.PurgeAt.Equal(expired.Add(window)) {
			t.Fatalf("purged %v as %+v, want deleted %s and due %s", purgedDue, record, expired, expired.Add(window))
		}
		if purgedPending {
			t.Fatal("an account inside its window was purged")
		}
		// A replay finds the deletion and keeps it.
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: pending.ID, Username: pending.Username, DeletedAt: &expired})[0], iam.ImportSkipped, iam.ImportDeleted)
		if got, err = f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(pending.ID)); err != nil || !got.DeletedAt.Equal(requested) {
			t.Fatalf("a replay moved the deletion: %v", err)
		}
		// The system deleted it: an operator restores it inside its window.
		rs, err := f.auth.Users().Restore(t.Context(), iam.SystemIdentity(), []string{pending.ID})
		goodBatch(t, rs, err)
		if got, err = f.auth.Users().Get(t.Context(), iam.UserByID(pending.ID)); err != nil || got.DeletedAt != nil {
			t.Fatalf("the restored account is not live: %v", err)
		}
		// The group's last owner was left as it was.
		if _, err := f.auth.Users().Get(t.Context(), iam.UserByID(owner.ID)); err != nil {
			t.Fatalf("the refused owner was deleted: %v", err)
		}
		roles, err := f.auth.Groups().Roles(t.Context(), iam.GroupByID(group.ID), []iam.Subject{iam.UserSubject(owner.ID)})
		noError(t, err)
		if roles[iam.UserSubject(owner.ID)] != f.shop.Owner {
			t.Fatal("the refused owner lost its group")
		}
	})
	t.Run("AK-J50-C03_a_ban_keeps_its_legacy_start_on_a_new_or_an_existing_account", func(t *testing.T) {
		f := newFixture(t)
		began := time.Now().UTC().Add(-400 * 24 * time.Hour).Truncate(time.Microsecond)
		// The source's accounts began before their bans (AK-J50-C07).
		joined := began.Add(-24 * time.Hour)
		reason := "legacy: disabled"
		disabled := iam.BanState{At: &began, Reason: &reason}
		wantBan := func(id string, by *string) {
			t.Helper()
			u, err := f.auth.Users().Get(t.Context(), iam.UserByID(id))
			noError(t, err)
			if b := u.Ban; b == nil || b.At == nil || !b.At.Equal(began) || b.Until != nil || b.Reason == nil || *b.Reason != reason || !equalPtr(b.By, by) || u.ExpiredBan != nil {
				t.Fatalf("ban %+v, want the open-ended %q from %s by %v", u.Ban, reason, began, by)
			}
		}
		// A new account: the open-ended ban as it stood.
		inserted := f.importRows(t, false, iam.ImportUser{Username: "disabledlegacy", Ban: &disabled})[0]
		wantRow(t, inserted, iam.ImportInserted, "")
		wantBan(inserted.UserID, nil)
		// An existing account: a merge imposes it as of its start, by its banner.
		live, banner := f.user(t), f.user(t)
		token := f.signIn(t, live)
		byBanner := disabled
		byBanner.By = &banner.ID
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, CreatedAt: &joined, Ban: &byBanner})[0], iam.ImportMerged, "")
		wantBan(live.ID, &banner.ID)
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("the banned account's session survived")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": live.Email, "password": live.Password}).want(t, http.StatusUnauthorized, "user_banned")
		if e := f.userEvent(t, iam.EventUserBanned, live.ID); !e.OccurredAt.Equal(began) || e.Reason != reason || e.Until != nil {
			t.Fatalf("user.banned is %+v, want reason %q from %s", e, reason, began)
		}
		// A ban in force is kept; a ban already over changes nothing.
		until := time.Now().UTC().Add(7 * 24 * time.Hour)
		otherStart := began.Add(24 * time.Hour)
		other := iam.BanState{At: &otherStart, Until: &until}
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, Ban: &other})[0], iam.ImportMerged, "")
		wantBan(live.ID, &banner.ID)
		over := time.Now().UTC().Add(-time.Hour)
		lapsed := f.user(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: lapsed.ID, Username: lapsed.Username, CreatedAt: &joined, Ban: &iam.BanState{At: &began, Until: &over}})[0], iam.ImportMerged, "")
		if u, err := f.auth.Users().Get(t.Context(), iam.UserByID(lapsed.ID)); err != nil || u.Ban != nil || u.ExpiredBan != nil {
			t.Fatalf("a lapsed ban was imposed on an existing account: %v", err)
		}
		f.signIn(t, lapsed)
		// A ban cannot begin after the import, on a new account or an existing one.
		later := time.Now().Add(time.Hour)
		future := iam.BanState{At: &later, Reason: &reason}
		wantRow(t, f.importRows(t, false, iam.ImportUser{Username: "futureban", Ban: &future})[0], iam.ImportRejected, iam.ImportInvalidBan)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: lapsed.ID, Username: lapsed.Username, Ban: &future})[0], iam.ImportRejected, iam.ImportInvalidBan)
		// The last owner of a group is refused and left as it was.
		_, owner, _ := f.ownedGroup(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: owner.ID, Username: owner.Username, CreatedAt: &joined, Ban: &disabled})[0], iam.ImportRejected, iam.ImportLastOwner)
		if u, err := f.auth.Users().Get(t.Context(), iam.UserByID(owner.ID)); err != nil || u.Ban != nil {
			t.Fatalf("the group's last owner was banned: %v", err)
		}
	})
	t.Run("AK-J50-C04_a_ban_of_unknown_start_stays_unknown_wherever_it_is_read_and_is_enforced_from_its_import", func(t *testing.T) {
		target := newSCIMTarget()
		f := newFixture(t, withTarget(target)...)
		f.startFleet(t)
		f.synced(t)
		_, session := f.rootOwner(t)
		live := f.user(t)
		target.await(t, live.ID)
		token := f.signIn(t, live)
		proof := f.resetProof(t, live.Email)
		reason := "legacy: disabled"
		unknown := iam.BanState{Reason: &reason}
		// A new account takes it as it is; an existing one by a merge.
		before := time.Now()
		inserted := f.importRows(t, false, iam.ImportUser{Username: "disabledundated", Ban: &unknown})[0]
		wantRow(t, inserted, iam.ImportInserted, "")
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, Ban: &unknown})[0], iam.ImportMerged, "")
		after := time.Now()
		banned := []string{inserted.UserID, live.ID}
		for _, id := range banned {
			u, err := f.auth.Users().Get(t.Context(), iam.UserByID(id))
			noError(t, err)
			if b := u.Ban; b == nil || banStart(t, b) != "null" || b.Until != nil || b.Reason == nil || *b.Reason != reason || b.By != nil || u.ExpiredBan != nil {
				t.Fatalf("ban of %s is %+v, want the open-ended %q of unknown start", id, u.Ban, reason)
			}
			var entry struct {
				Ban map[string]json.RawMessage `json:"ban"`
			}
			r := f.call(t, "GET", "/admin/users/"+id, session.AccessToken, nil)
			r.want(t, http.StatusOK, "")
			decode(t, r.body, &entry)
			if string(entry.Ban["at"]) != "null" {
				t.Fatalf("GET /admin/users/{id} answered %s", r.body)
			}
		}
		// In force: listed as banned, never as active, at the same unknown start.
		var list struct {
			Data []struct {
				ID  string                     `json:"id"`
				Ban map[string]json.RawMessage `json:"ban"`
			} `json:"data"`
		}
		r := f.call(t, "GET", "/admin/users?status=banned", session.AccessToken, nil)
		r.want(t, http.StatusOK, "")
		decode(t, r.body, &list)
		var listed []string
		for _, e := range list.Data {
			if string(e.Ban["at"]) != "null" {
				t.Fatalf("GET /admin/users?status=banned answered %s", r.body)
			}
			listed = append(listed, e.ID)
		}
		slices.Sort(listed)
		slices.Sort(banned)
		if !slices.Equal(listed, banned) {
			t.Fatalf("status=banned lists %v, want %v", listed, banned)
		}
		active, err := f.auth.Users().List(t.Context(), iam.UserQuery{Status: iam.UserStatusActive})
		noError(t, err)
		for _, e := range active.Items {
			if slices.Contains(banned, e.ID) {
				t.Fatalf("status=active lists the banned %s", e.ID)
			}
		}
		// Enforced at once: the session is revoked, sign-in refused, and the
		// directory sees both inactive.
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("the banned account's session survived")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": live.Email, "password": live.Password}).want(t, http.StatusUnauthorized, "user_banned")
		for _, id := range banned {
			eventually(t, "the directory deactivating "+id, func() bool {
				active, held := target.active(id)
				return held && !active
			})
		}
		// An event is never undated: user.banned is when AuthKit recorded it.
		if e := f.userEvent(t, iam.EventUserBanned, live.ID); e.OccurredAt.Before(before) || e.OccurredAt.After(after) || e.Reason != reason {
			t.Fatalf("user.banned is %+v, want reason %q recorded between %s and %s", e, reason, before, after)
		}
		// The ban voided proofs issued before it, as a dated one does.
		noError(t, f.auth.Users().Unban(t.Context(), iam.SystemIdentity(), live.ID))
		f.call(t, "POST", "/password/reset/confirm", "", map[string]string{"token": proof, "new_password": "Pre-ban-reset-password-6"}).want(t, http.StatusBadRequest, "invalid_link")
		f.signIn(t, live)
	})
	t.Run("AK-J50-C05_a_deletion_before_the_accounts_creation_is_invalid_and_leaves_it_as_it_was", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		created := time.Date(2019, 6, 1, 0, 0, 0, 0, time.UTC)
		earlier := created.Add(-24 * time.Hour)
		// A new account: before its own creation is invalid, at it is not, and
		// an unknown creation refuses nothing.
		rows := f.importRows(t, false,
			iam.ImportUser{Username: "deletedbeforecreated", CreatedAt: &created, DeletedAt: &earlier},
			iam.ImportUser{Username: "deletedascreated", CreatedAt: &created, DeletedAt: &created},
			iam.ImportUser{Username: "deletedundated", DeletedAt: &earlier})
		wantRow(t, rows[0], iam.ImportRejected, iam.ImportInvalidDeletedAt)
		wantRow(t, rows[1], iam.ImportInserted, "")
		wantRow(t, rows[2], iam.ImportInserted, "")
		// An existing account created now: an hour ago is before it.
		live := f.user(t)
		token := f.signIn(t, live)
		hourAgo := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
		future := time.Now().UTC().Add(time.Hour)
		for _, at := range []time.Time{hourAgo, future} {
			wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, DeletedAt: &at, PublicMetadata: map[string]any{"refused": true}})[0], iam.ImportRejected, iam.ImportInvalidDeletedAt)
		}
		u, err := f.auth.Users().Get(t.Context(), iam.UserByID(live.ID))
		noError(t, err)
		if u.DeletedAt != nil || u.PublicMetadata["refused"] != nil {
			t.Fatalf("a refused merge changed the account: %+v", u)
		}
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		noError(t, f.auth.CheckSession(t.Context(), cl))
		// The merge compares with the creation it leaves: the row's earlier one.
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, CreatedAt: &created, DeletedAt: &hourAgo})[0], iam.ImportMerged, "")
		got, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(live.ID))
		noError(t, err)
		if got.DeletedAt == nil || !got.DeletedAt.Equal(hourAgo) {
			t.Fatalf("deleted at %v, want %s", got.DeletedAt, hourAgo)
		}
	})
	t.Run("AK-J50-C06_the_hosts_ban_of_unknown_start_is_stored_as_unknown_and_replaces_one_in_force", func(t *testing.T) {
		f := newFixture(t)
		reason := "legacy: deletion requested"
		wantBan := func(id string, start *time.Time, until *time.Time, reason string) {
			t.Helper()
			u, err := f.auth.Users().Get(t.Context(), iam.UserByID(id))
			noError(t, err)
			b := u.Ban
			if b == nil || (b.At == nil) != (start == nil) || b.At != nil && !b.At.Equal(*start) || (b.Until == nil) != (until == nil) || b.Until != nil && !b.Until.Equal(*until) || b.Reason == nil || *b.Reason != reason || b.By != nil {
				t.Fatalf("ban of %s is %+v, want %q from %v until %v", id, b, reason, start, until)
			}
		}
		live := f.user(t)
		token := f.signIn(t, live)
		before := time.Now()
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), live.ID, iam.Ban{Reason: reason, StartUnknown: true}))
		after := time.Now()
		wantBan(live.ID, nil, nil, reason)
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("the banned account's session survived")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": live.Email, "password": live.Password}).want(t, http.StatusUnauthorized, "user_banned")
		if e := f.userEvent(t, iam.EventUserBanned, live.ID); e.OccurredAt.Before(before) || e.OccurredAt.After(after) {
			t.Fatalf("user.banned occurred at %s, want when recorded", e.OccurredAt)
		}
		// KeepExisting keeps the ban in force as it is.
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), live.ID, iam.Ban{Reason: "another", KeepExisting: true, StartUnknown: true}))
		wantBan(live.ID, nil, nil, reason)
		// It replaces a dated ban in force, start and all.
		began := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Microsecond)
		joined := began.Add(-24 * time.Hour)
		old := "legacy: disabled"
		dated := f.user(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: dated.ID, Username: dated.Username, CreatedAt: &joined, Ban: &iam.BanState{At: &began, Reason: &old}})[0], iam.ImportMerged, "")
		wantBan(dated.ID, &began, nil, old)
		until := time.Now().UTC().Add(7 * 24 * time.Hour).Truncate(time.Microsecond)
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), dated.ID, iam.Ban{Reason: reason, Until: &until, StartUnknown: true}))
		wantBan(dated.ID, nil, &until, reason)
		// Without it a ban begins now.
		before = time.Now().UTC().Truncate(time.Microsecond)
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), dated.ID, iam.Ban{Reason: reason}))
		u, err := f.auth.Users().Get(t.Context(), iam.UserByID(dated.ID))
		noError(t, err)
		if b := u.Ban; b == nil || b.At == nil || b.At.Before(before) || b.At.After(time.Now()) {
			t.Fatalf("a ban without StartUnknown is %+v, want one beginning now", b)
		}
	})
	t.Run("AK-J50-C07_a_ban_start_before_the_accounts_creation_is_invalid_and_leaves_it_as_it_was", func(t *testing.T) {
		f := newFixture(t)
		created := time.Date(2019, 6, 1, 0, 0, 0, 0, time.UTC)
		earlier := created.Add(-24 * time.Hour)
		reason := "legacy: subscription"
		ban := func(at time.Time) *iam.BanState { return &iam.BanState{At: &at, Reason: &reason} }
		// A new account: before its own creation is invalid, at it is not, and
		// an unknown creation refuses nothing.
		rows := f.importRows(t, false,
			iam.ImportUser{Username: "bannedbeforecreated", CreatedAt: &created, Ban: ban(earlier)},
			iam.ImportUser{Username: "bannedascreated", CreatedAt: &created, Ban: ban(created)},
			iam.ImportUser{Username: "bannedundated", Ban: ban(earlier)})
		wantRow(t, rows[0], iam.ImportRejected, iam.ImportInvalidBan)
		wantRow(t, rows[1], iam.ImportInserted, "")
		wantRow(t, rows[2], iam.ImportInserted, "")
		// An existing account created now: an hour ago is before it, and the
		// refused merge changes nothing.
		live := f.user(t)
		token := f.signIn(t, live)
		hourAgo := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, Ban: ban(hourAgo), PublicMetadata: map[string]any{"refused": true}})[0], iam.ImportRejected, iam.ImportInvalidBan)
		u, err := f.auth.Users().Get(t.Context(), iam.UserByID(live.ID))
		noError(t, err)
		if u.Ban != nil || u.PublicMetadata["refused"] != nil {
			t.Fatalf("a refused merge changed the account: %+v", u)
		}
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		noError(t, f.auth.CheckSession(t.Context(), cl))
		// The merge compares with the creation it leaves: the row's earlier one.
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, CreatedAt: &created, Ban: ban(hourAgo)})[0], iam.ImportMerged, "")
		if u, err = f.auth.Users().Get(t.Context(), iam.UserByID(live.ID)); err != nil || u.Ban == nil || u.Ban.At == nil || !u.Ban.At.Equal(hourAgo) {
			t.Fatalf("merged ban is %+v, want one from %s: %v", u.Ban, hourAgo, err)
		}
	})
	t.Run("AK-J50-C08_the_hosts_ban_keeps_a_known_past_start_and_nobody_else_states_one", func(t *testing.T) {
		f := newFixture(t)
		reason := "legacy: subscription"
		joined := time.Now().UTC().Add(-400 * 24 * time.Hour).Truncate(time.Microsecond)
		began := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Microsecond)
		live := f.user(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, CreatedAt: &joined})[0], iam.ImportMerged, "")
		token := f.signIn(t, live)
		wantBan := func(until *time.Time) {
			t.Helper()
			u, err := f.auth.Users().Get(t.Context(), iam.UserByID(live.ID))
			noError(t, err)
			b := u.Ban
			if b == nil || b.At == nil || !b.At.Equal(began) || (b.Until == nil) != (until == nil) || b.Until != nil && !b.Until.Equal(*until) || b.Reason == nil || *b.Reason != reason || b.By != nil {
				t.Fatalf("ban is %+v, want %q from %s until %v", b, reason, began, until)
			}
		}
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), live.ID, iam.Ban{Reason: reason, At: &began}))
		wantBan(nil)
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("the banned account's session survived")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": live.Email, "password": live.Password}).want(t, http.StatusUnauthorized, "user_banned")
		if e := f.userEvent(t, iam.EventUserBanned, live.ID); !e.OccurredAt.Equal(began) {
			t.Fatalf("user.banned occurred at %s, want %s", e.OccurredAt, began)
		}
		// Legacy extending the ban: it replaces the one in force, start kept.
		until := time.Now().UTC().Add(7 * 24 * time.Hour).Truncate(time.Microsecond)
		noError(t, f.auth.Users().Ban(t.Context(), iam.SystemIdentity(), live.ID, iam.Ban{Reason: reason, At: &began, Until: &until}))
		wantBan(&until)
		// Refused, the ban left as it was: a start in the future, before the
		// account's creation, beside StartUnknown, or from an administrator.
		_, session := f.rootOwner(t)
		admin := f.identity(t, session.AccessToken)
		future, beforeCreation := time.Now().Add(time.Hour), joined.Add(-24*time.Hour)
		for name, c := range map[string]struct {
			who   auth.Identity
			ban   iam.Ban
			param string
		}{
			"future":                      {iam.SystemIdentity(), iam.Ban{Reason: "x", At: &future}, "at"},
			"before creation":             {iam.SystemIdentity(), iam.Ban{Reason: "x", At: &beforeCreation}, "at"},
			"both":                        {iam.SystemIdentity(), iam.Ban{Reason: "x", At: &began, StartUnknown: true}, "at"},
			"administrator":               {admin, iam.Ban{Reason: "x", At: &began}, "at"},
			"administrator unknown start": {admin, iam.Ban{Reason: "x", StartUnknown: true}, "start_unknown"},
		} {
			err := f.auth.Users().Ban(t.Context(), c.who, live.ID, c.ban)
			if e, ok := iam.AsError(err); !ok || e.Code() != "invalid_request" || e.Param() != c.param {
				t.Fatalf("%s: Ban answered %v, want invalid_request on %s", name, err, c.param)
			}
			wantBan(&until)
		}
		// The HTTP route takes no start: an administrator's ban begins now.
		f.call(t, "PUT", "/admin/users/"+live.ID+"/ban", session.AccessToken, map[string]any{"reason": "x", "at": began}).want(t, http.StatusBadRequest, "invalid_request")
		wantBan(&until)
	})
	t.Run("AK-J50-C09_the_host_removes_an_imported_password_and_it_signs_in_nowhere", func(t *testing.T) {
		f := newFixture(t)
		u := f.user(t)
		token := f.signIn(t, u)
		_, session := f.rootOwner(t)
		admin := f.identity(t, session.AccessToken)
		other := "Another-password-1"
		for name, c := range map[string]struct {
			who    auth.Identity
			update iam.UserUpdate
			want   error
		}{
			"administrator":   {admin, iam.UserUpdate{RemovePassword: true}, iam.ErrInsufficientAuthority},
			"with a password": {iam.SystemIdentity(), iam.UserUpdate{RemovePassword: true, Password: &other}, nil},
			"with a hash":     {iam.SystemIdentity(), iam.UserUpdate{RemovePassword: true, PasswordHash: &iam.PasswordHash{Hash: "x", Algo: iam.HashBcrypt}}, nil},
		} {
			_, err := f.auth.Users().Update(t.Context(), c.who, u.ID, c.update)
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("%s: Update answered %v, want %v", name, err, c.want)
			}
			if e, ok := iam.AsError(err); c.want == nil && (!ok || e.Code() != "invalid_request" || e.Param() != "password") {
				t.Fatalf("%s: Update answered %v, want invalid_request on password", name, err)
			}
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": u.Email, "password": u.Password}).want(t, http.StatusOK, "")
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{RemovePassword: true})
		noError(t, err)
		cl, err := verifyToken(t, f.auth, token.AccessToken)
		noError(t, err)
		if !errors.Is(f.auth.CheckSession(t.Context(), cl), iam.ErrSessionRevoked) {
			t.Fatal("a session survived the password removal")
		}
		f.call(t, "POST", "/password/login", "", map[string]string{"identifier": u.Email, "password": u.Password}).want(t, http.StatusUnauthorized, "")
		// A repeat finds no password and changes nothing: no credential revocation.
		version := func() (v int64) {
			t.Helper()
			noError(t, f.pool.QueryRow(t.Context(), "SELECT credential_version FROM "+pgx.Identifier{f.schema, "users"}.Sanitize()+" WHERE id=$1", u.ID).Scan(&v))
			return v
		}
		before := version()
		_, err = f.auth.Users().Update(t.Context(), iam.SystemIdentity(), u.ID, iam.UserUpdate{RemovePassword: true})
		noError(t, err)
		if after := version(); after != before {
			t.Fatalf("a repeat removal moved the credential version from %d to %d", before, after)
		}
	})
}

// banStart is a ban's start as its JSON carries it: null when unknown.
func banStart(t *testing.T, b *iam.BanState) string {
	t.Helper()
	raw, err := json.Marshal(b)
	noError(t, err)
	var fields map[string]json.RawMessage
	noError(t, json.Unmarshal(raw, &fields))
	return string(fields["at"])
}

// active is whether the target holds userID, and as active.
func (s *scimTarget) active(userID string) (active, held bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.ExternalID == userID {
			return u.Active != nil && *u.Active, true
		}
	}
	return false, false
}

func equalPtr(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

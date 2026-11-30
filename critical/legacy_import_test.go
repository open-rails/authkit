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

	"github.com/open-rails/authkit"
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
	res, err := f.auth.ImportUsers(t.Context(), rows, o)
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
		page, err := f.auth.ListUsers(t.Context(), iam.UserQuery{Sort: iam.UserSortCreatedAt, Desc: desc, Page: iam.PageRequest{Limit: 1, Cursor: cursor}})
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
	page, err := f.auth.ListEvents(t.Context(), iam.EventQuery{Limit: 500, Kinds: []iam.EventKind{kind}})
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
		got, err := f.auth.User(t.Context(), iam.UserByID(undated))
		noError(t, err)
		if got.CreatedAt != nil {
			t.Fatalf("an unknown creation time was stored as %s", got.CreatedAt)
		}
		users, err := f.auth.Users(t.Context(), []string{undated, dated})
		noError(t, err)
		if users[undated].CreatedAt != nil || users[dated].CreatedAt == nil || !users[dated].CreatedAt.Equal(known) {
			t.Fatal("Users invented or lost a creation time")
		}
		public, err := f.auth.PublicUsers(t.Context(), []string{undated})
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
		if got, err = f.auth.User(t.Context(), iam.UserByID(undated)); err != nil || got.CreatedAt != nil {
			t.Fatalf("a merge without a creation time dated the account: %v", err)
		}
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: undated, Username: "undated", CreatedAt: &known})[0], iam.ImportMerged, "")
		later := known.Add(time.Hour)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: undated, Username: "undated", CreatedAt: &later})[0], iam.ImportMerged, "")
		if got, err = f.auth.User(t.Context(), iam.UserByID(undated)); err != nil || got.CreatedAt == nil || !got.CreatedAt.Equal(known) {
			t.Fatalf("merged creation time is %v, want %s: %v", got.CreatedAt, known, err)
		}
		// SCIM's meta.created is the account's creation; unknown, it is absent.
		const secret = "a legacy directory reader's secret"
		sum := sha256.Sum256([]byte(secret))
		as := authtest.NewAuthorizationServer(t, authtest.WithConfig(func(c *authkit.Config) {
			scim := strings.TrimRight(c.Issuer, "/") + "/scim/v2"
			c.AuthorizationServer.Clients = []authkit.OAuthClientConfig{{ID: "legacy-reader", SecretSHA256: hex.EncodeToString(sum[:]), GrantTypes: []authkit.OAuthGrantType{authkit.GrantClientCredentials}, Resources: []string{scim}}}
		}))
		res, err := as.Client.ImportUsers(t.Context(), []iam.ImportUser{{Username: "undatedscim"}}, iam.ImportOptions{})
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
		rows := f.importRows(t, true,
			iam.ImportUser{ID: pending.ID, Username: pending.Username, DeletedAt: &requested},
			iam.ImportUser{ID: due.ID, Username: due.Username, DeletedAt: &expired},
			iam.ImportUser{ID: owner.ID, Username: owner.Username, DeletedAt: &requested})
		wantRow(t, rows[0], iam.ImportMerged, "")
		wantRow(t, rows[1], iam.ImportMerged, "")
		wantRow(t, rows[2], iam.ImportRejected, iam.ImportLastOwner)
		if _, err := f.auth.User(t.Context(), iam.UserByID(pending.ID)); !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatalf("a merged deletion left the account live: %v", err)
		}
		got, err := f.auth.User(t.Context(), iam.UserByID(pending.ID), authkit.IncludeDeleted())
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
		if got, err = f.auth.User(t.Context(), iam.UserByID(pending.ID), authkit.IncludeDeleted()); err != nil || !got.DeletedAt.Equal(requested) {
			t.Fatalf("a replay moved the deletion: %v", err)
		}
		// The system deleted it: an operator restores it inside its window.
		rs, err := f.auth.RestoreUsers(t.Context(), iam.SystemIdentity(), []string{pending.ID})
		goodBatch(t, rs, err)
		if got, err = f.auth.User(t.Context(), iam.UserByID(pending.ID)); err != nil || got.DeletedAt != nil {
			t.Fatalf("the restored account is not live: %v", err)
		}
		// The group's last owner was left as it was.
		if _, err := f.auth.User(t.Context(), iam.UserByID(owner.ID)); err != nil {
			t.Fatalf("the refused owner was deleted: %v", err)
		}
		roles, err := f.auth.GroupRoles(t.Context(), iam.GroupByID(group.ID), []iam.Subject{iam.UserSubject(owner.ID)})
		noError(t, err)
		if roles[iam.UserSubject(owner.ID)] != f.shop.Owner {
			t.Fatal("the refused owner lost its group")
		}
	})
	t.Run("AK-J50-C03_a_ban_keeps_its_legacy_start_on_a_new_or_an_existing_account", func(t *testing.T) {
		f := newFixture(t)
		began := time.Now().UTC().Add(-400 * 24 * time.Hour).Truncate(time.Microsecond)
		reason := "legacy: disabled"
		disabled := iam.BanState{At: began, Reason: &reason}
		wantBan := func(id string, by *string) {
			t.Helper()
			u, err := f.auth.User(t.Context(), iam.UserByID(id))
			noError(t, err)
			if b := u.Ban; b == nil || !b.At.Equal(began) || b.Until != nil || b.Reason == nil || *b.Reason != reason || !equalPtr(b.By, by) || u.ExpiredBan != nil {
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
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, Ban: &byBanner})[0], iam.ImportMerged, "")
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
		other := iam.BanState{At: began.Add(24 * time.Hour), Until: &until}
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: live.ID, Username: live.Username, Ban: &other})[0], iam.ImportMerged, "")
		wantBan(live.ID, &banner.ID)
		over := time.Now().UTC().Add(-time.Hour)
		lapsed := f.user(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: lapsed.ID, Username: lapsed.Username, Ban: &iam.BanState{At: began, Until: &over}})[0], iam.ImportMerged, "")
		if u, err := f.auth.User(t.Context(), iam.UserByID(lapsed.ID)); err != nil || u.Ban != nil || u.ExpiredBan != nil {
			t.Fatalf("a lapsed ban was imposed on an existing account: %v", err)
		}
		f.signIn(t, lapsed)
		// A ban cannot begin after the import, on a new account or an existing one.
		future := iam.BanState{At: time.Now().Add(time.Hour), Reason: &reason}
		wantRow(t, f.importRows(t, false, iam.ImportUser{Username: "futureban", Ban: &future})[0], iam.ImportRejected, iam.ImportInvalidBan)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: lapsed.ID, Username: lapsed.Username, Ban: &future})[0], iam.ImportRejected, iam.ImportInvalidBan)
		// The last owner of a group is refused and left as it was.
		_, owner, _ := f.ownedGroup(t)
		wantRow(t, f.importRows(t, true, iam.ImportUser{ID: owner.ID, Username: owner.Username, Ban: &disabled})[0], iam.ImportRejected, iam.ImportLastOwner)
		if u, err := f.auth.User(t.Context(), iam.UserByID(owner.ID)); err != nil || u.Ban != nil {
			t.Fatalf("the group's last owner was banned: %v", err)
		}
	})
}

func equalPtr(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

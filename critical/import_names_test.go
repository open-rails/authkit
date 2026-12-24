package critical_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/naming"
)

// An imported row with an ID whose username AuthKit holds for anyone else
// lands as the first free <name>-<n>; the account it imported is never
// renamed.
func TestCriticalImportNames(t *testing.T) {
	t.Parallel()
	suffix := func() string {
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	create := func(t *testing.T, f *fixture, name string) iam.User {
		t.Helper()
		u, err := f.auth.Users().Create(t.Context(), iam.NewUser{Email: strings.ToLower(name) + "@example.com", Username: name})
		noError(t, err)
		return u
	}
	imported := func(t *testing.T, f *fixture, merge bool, rows []iam.ImportUser) iam.ImportResult {
		t.Helper()
		o := iam.ImportOptions{}
		if merge {
			o.OnConflict = iam.ImportMerge
		}
		res, err := f.auth.Imports().Users(t.Context(), rows, o)
		noError(t, err)
		return res
	}
	// named fails unless the account is named name and resolves by it.
	named := func(t *testing.T, f *fixture, id, name string) {
		t.Helper()
		u, err := f.auth.Users().Get(t.Context(), iam.UserByID(id))
		noError(t, err)
		if u.Username != name {
			t.Fatalf("account %s is named %q, want %q", id, u.Username, name)
		}
		got, err := f.auth.Users().ResolveUsername(t.Context(), name)
		noError(t, err)
		if got.ID != id || got.IsAlias {
			t.Fatalf("%q resolves to %+v, want %s", name, got, id)
		}
	}

	t.Run("AK-J51-C10_a_row_whose_name_is_held_lands_as_name_n", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		s := suffix()
		holder := create(t, f, "Paul_"+s)
		// "-I" has the key of "-1": that suffix is skipped.
		first := imported(t, f, false, []iam.ImportUser{{Username: "Paul_" + s + "-I"}})
		wantRow(t, first.Rows[0], iam.ImportInserted, "")
		former := create(t, f, "Former_"+s)
		later := "Later_" + s
		_, err := f.auth.Users().Update(t.Context(), iam.SystemIdentity(), former.ID, iam.UserUpdate{Username: &later})
		noError(t, err)
		deleted := create(t, f, "Gone_"+s)
		rs, err := f.auth.Users().Delete(t.Context(), iam.SystemIdentity(), []string{deleted.ID})
		goodBatch(t, rs, err)
		purged := create(t, f, "Purged_"+s)
		rs, err = f.auth.Users().Purge(t.Context(), []string{purged.ID})
		goodBatch(t, rs, err)
		f.purged(t, purged.ID)
		f.register(t, "pending-"+s+"@example.com", "Pending_"+s).want(t, http.StatusAccepted, "")
		long := "Long_" + s + strings.Repeat("x", 64-len("Long_"+s))
		wantRow(t, imported(t, f, false, []iam.ImportUser{{Username: long}}).Rows[0], iam.ImportInserted, "")

		cases := []struct {
			name, want string
			hold       iam.NameHold
		}{
			{"Paul_" + s, "Paul_" + s + "-2", iam.NameHoldCurrent},
			{"PauI_" + s, "PauI_" + s + "-3", iam.NameHoldCurrent}, // a lookalike, after the row before
			{"Former_" + s, "Former_" + s + "-1", iam.NameHoldFormer},
			{"Gone_" + s, "Gone_" + s + "-1", iam.NameHoldDeleted},
			{"Purged_" + s, "Purged_" + s + "-1", iam.NameHoldPurged},
			{"Pending_" + s, "Pending_" + s + "-1", iam.NameHoldPending},
			{"Twin_" + s, "", ""},
			{"TWIN_" + s, "TWIN_" + s + "-1", iam.NameHoldCurrent}, // the row before's
			{long, long[:62] + "-1", iam.NameHoldCurrent},
		}
		rows := make([]iam.ImportUser, len(cases))
		for i, c := range cases {
			rows[i] = iam.ImportUser{ID: uuid.NewString(), Username: c.name}
		}
		res := imported(t, f, false, rows)
		if res.Inserted != len(cases) || res.Renamed != len(cases)-1 || res.Rejected != 0 {
			t.Fatalf("import counted %+v", res)
		}
		for i, c := range cases {
			row := res.Rows[i]
			wantRow(t, row, iam.ImportInserted, "")
			if row.UserID != rows[i].ID || row.Username != c.want || row.NameHold != c.hold {
				t.Fatalf("%q imported as %+v, want %q held as %q", c.name, row, c.want, c.hold)
			}
			name := c.want
			if name == "" {
				name = c.name
			}
			named(t, f, row.UserID, name)
		}
		// The holders keep their names.
		named(t, f, holder.ID, "Paul_"+s)
		named(t, f, first.Rows[0].UserID, "Paul_"+s+"-I")
		if got, err := f.auth.Users().ResolveUsername(t.Context(), "Former_"+s); err != nil || got.ID != former.ID || !got.IsAlias {
			t.Fatalf("the former name resolves to %+v, %v", got, err)
		}
		f.register(t, "pending-b-"+s+"@example.com", "Pending_"+s).want(t, http.StatusBadRequest, "username_in_use")
	})

	t.Run("a_legacy_username_is_preserved_across_batches", func(t *testing.T) {
		f := newFixture(t)
		held := create(t, f, "Legacy_"+suffix()).Username
		control := create(t, f, "Control_"+suffix()).Username
		later := iam.ImportUser{ID: uuid.NewString(), Username: strings.ToUpper(held) + "-I"}
		first := []iam.ImportUser{
			{ID: uuid.NewString(), Username: held},
			{ID: uuid.NewString(), Username: control},
		}
		options := iam.ImportOptions{ReservedUsernameKeys: map[string]struct{}{
			naming.Key(held):           {},
			naming.Key(control):        {},
			naming.Key(later.Username): {},
		}}
		batch1, err := f.auth.Imports().Users(t.Context(), first, options)
		noError(t, err)
		batch2, err := f.auth.Imports().Users(t.Context(), []iam.ImportUser{later}, options)
		noError(t, err)
		for _, row := range batch1.Rows {
			wantRow(t, row, iam.ImportInserted, "")
		}
		wantRow(t, batch2.Rows[0], iam.ImportInserted, "")
		named(t, f, first[1].ID, control+"-1")
		if batch1.Rows[0].Username != held+"-2" || batch2.Rows[0].Username != "" {
			t.Fatalf("first batch used %q and later owner was renamed to %q, want %q and no rename", batch1.Rows[0].Username, batch2.Rows[0].Username, held+"-2")
		}
		named(t, f, first[0].ID, held+"-2")
		named(t, f, later.ID, later.Username)
	})

	t.Run("AK-J51-C11_an_imported_account_is_never_renamed_and_a_rerun_changes_nothing", func(t *testing.T) {
		f := newFixture(t)
		f.startFleet(t)
		s := suffix()
		create(t, f, "Held_"+s)
		other := create(t, f, "Other_"+s)
		live := create(t, f, "Live_"+s)
		// A source deletion whose window is over is purged, leaving its name
		// reserved for that account.
		deletedAt := time.Now().UTC().Add(-45 * 24 * time.Hour).Truncate(time.Microsecond)
		gone := uuid.NewString()
		wantRow(t, imported(t, f, false, []iam.ImportUser{{ID: gone, Username: "Self_" + s, DeletedAt: &deletedAt}}).Rows[0], iam.ImportInserted, "")
		f.purged(t, gone)

		rows := []iam.ImportUser{
			{ID: uuid.NewString(), Username: "Held_" + s},
			{ID: uuid.NewString(), Username: "Fresh_" + s},
			// The account its ID names, whoever holds its name.
			{ID: live.ID, Username: "Other_" + s},
			// The purged account its ID names.
			{ID: gone, Username: "Self_" + s},
		}
		res := imported(t, f, false, rows)
		if res.Inserted != 2 || res.Renamed != 1 || res.Skipped != 2 || res.Rejected != 0 {
			t.Fatalf("first run counted %+v", res)
		}
		if row := res.Rows[0]; row.Username != "Held_"+s+"-1" || row.NameHold != iam.NameHoldCurrent {
			t.Fatalf("a held name imported as %+v", row)
		}
		if row := res.Rows[2]; row.Status != iam.ImportSkipped || row.Reason != iam.ImportAlreadyExists || row.MatchedBy != iam.ImportMatchID || row.UserID != live.ID || row.Username != "" {
			t.Fatalf("a row of an existing account imported as %+v", row)
		}
		if row := res.Rows[3]; row.Status != iam.ImportSkipped || row.Reason != iam.ImportDeleted || row.UserID != gone || row.Username != "" {
			t.Fatalf("a row of a purged account imported as %+v", row)
		}
		if _, err := f.auth.Users().GetIncludingDeleted(t.Context(), iam.UserByID(gone)); !errors.Is(err, iam.ErrUserNotFound) {
			t.Fatalf("the purged account came back: %v", err)
		}
		named(t, f, live.ID, "Live_"+s)
		named(t, f, other.ID, "Other_"+s)

		// A rerun, as a skip and as a merge, finds every account by its ID.
		for _, merge := range []bool{false, true} {
			again := imported(t, f, merge, rows)
			if again.Inserted != 0 || again.Renamed != 0 || again.Rejected != 0 || again.Skipped+again.Merged != len(rows) {
				t.Fatalf("a rerun (merge %v) counted %+v", merge, again)
			}
			for i, row := range again.Rows {
				if row.Username != "" || row.MatchedBy != iam.ImportMatchID || (i < 3 && row.UserID != res.Rows[i].UserID) {
					t.Fatalf("a rerun (merge %v) imported row %d as %+v", merge, i, row)
				}
			}
			named(t, f, res.Rows[0].UserID, "Held_"+s+"-1")
			named(t, f, res.Rows[1].UserID, "Fresh_"+s)
			named(t, f, live.ID, "Live_"+s)
		}

		// A row without an ID is identified by its name, in any spelling of its
		// key: never renamed.
		bare := imported(t, f, false, []iam.ImportUser{{Username: "OTHER_" + s}, {Username: "Self_" + s}, {Username: "Solo_" + s}, {Username: "S0LO_" + s}})
		if row := bare.Rows[0]; row.Status != iam.ImportSkipped || row.Reason != iam.ImportAlreadyExists || row.MatchedBy != iam.ImportMatchUsername || row.UserID != other.ID {
			t.Fatalf("a row without an ID naming an account imported as %+v", row)
		}
		wantRow(t, bare.Rows[1], iam.ImportRejected, iam.ImportUsernameUnavailable)
		wantRow(t, bare.Rows[2], iam.ImportInserted, "")
		if row := bare.Rows[3]; row.Status != iam.ImportSkipped || row.Reason != iam.ImportDuplicateInBatch || row.MatchedBy != iam.ImportMatchUsername || row.UserID != bare.Rows[2].UserID {
			t.Fatalf("a lookalike without an ID in one batch imported as %+v", row)
		}
		named(t, f, bare.Rows[2].UserID, "Solo_"+s)
	})
}

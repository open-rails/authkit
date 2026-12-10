package engine

import (
	"context"
	"math"
	"slices"
	"strings"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/cursor"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/naming"
	"github.com/open-rails/authkit/internal/ops"
	policy "github.com/open-rails/authkit/naming"
)

// Reserved names: the claims holding a name for no one who may claim it.
// Operators list them and release them; an account's name is never one.

var (
	reservationHolds = []iam.NameHold{iam.NameHoldDeleted, iam.NameHoldFormer, iam.NameHoldPurged, iam.NameHoldPending}
	releasableHolds  = []iam.NameHold{iam.NameHoldFormer, iam.NameHoldPurged, iam.NameHoldPending}
)

// holdFilter is the holds a query selects: of among, every one when empty.
// A hold outside among is invalid_request (param holds).
func holdFilter(holds, among []iam.NameHold) ([]string, error) {
	if len(holds) == 0 {
		holds = among
	}
	for _, h := range holds {
		if !slices.Contains(among, h) {
			return nil, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("holds"))
		}
	}
	return holdNames(holds), nil
}

func holdNames(holds []iam.NameHold) []string {
	out := make([]string, len(holds))
	for i, h := range holds {
		out[i] = string(h)
	}
	return out
}

// reservationKey is the key a name filter selects; nil for none.
func reservationKey(name string) *string {
	if name = strings.TrimSpace(name); name == "" {
		return nil
	}
	key := naming.Key(name)
	return &key
}

// reservationOf is a listed claim. A deleted account's name, still its
// account's, frees when the naming policy says unless the account is restored.
func reservationOf(r db.NameReservationsRow) iam.NameReservation {
	expires := r.ExpiresAt
	if r.Hold == string(iam.NameHoldDeleted) && r.DeletedAt != nil {
		at := policy.DeletedNameExpiry(*r.DeletedAt)
		expires = &at
	}
	return iam.NameReservation{Name: r.Name, Hold: iam.NameHold(r.Hold), OwnerID: r.OwnerID, ExpiresAt: expires}
}

// NameReservations lists the tenant's reserved names by key.
func (s *Engine) NameReservations(ctx context.Context, q iam.NameReservationQuery) (iam.ListPage[iam.NameReservation], error) {
	if err := s.requirePG(); err != nil {
		return iam.ListPage[iam.NameReservation]{}, err
	}
	tenant, err := s.tenantID(ctx)
	if err != nil {
		return iam.ListPage[iam.NameReservation]{}, err
	}
	holds, err := holdFilter(q.Holds, reservationHolds)
	if err != nil {
		return iam.ListPage[iam.NameReservation]{}, err
	}
	keys, err := cursor.Keys(strings.TrimSpace(q.Page.Cursor), 1)
	if err != nil {
		return iam.ListPage[iam.NameReservation]{}, err
	}
	limit := q.Page.PageLimit()
	rows, err := s.readQueries().NameReservations(ctx, db.NameReservationsParams{PendingUntil: s.pendingHoldEnd(), TenantID: tenant.String(), Now: s.namingNow(),
		Key: reservationKey(q.Name), After: keys[0], Holds: holds, PageLimit: int64(limit) + 1})
	if err != nil {
		return iam.ListPage[iam.NameReservation]{}, err
	}
	out := iam.ListPage[iam.NameReservation]{Items: make([]iam.NameReservation, 0, min(len(rows), limit))}
	for _, r := range rows[:min(len(rows), limit)] {
		out.Items = append(out.Items, reservationOf(r))
	}
	if len(rows) > limit {
		out.Next = pageCursor(rows[limit-1].Key)
	}
	return out, nil
}

// ReleaseNames frees the reservations r selects, under CAP(root:users:delete)
// and, for a former name, ACCT over its owner. The check comes first, so a
// caller without it learns nothing of the request. Every released name is
// recorded in the transaction that frees it, with r.Reason.
func (s *Engine) ReleaseNames(ctx context.Context, a auth.Identity, r iam.NameRelease, opts ...ops.Option) (iam.NameReleaseResult, error) {
	out := iam.NameReleaseResult{Released: []iam.NameReservation{}, DryRun: r.DryRun}
	if err := noOptions("ReleaseNames", opts); err != nil {
		return out, err
	}
	if err := requireIdentity(a); err != nil {
		return out, err
	}
	if err := s.requirePG(); err != nil {
		return out, err
	}
	tenantID, err := s.tenantID(ctx)
	if err != nil {
		return out, err
	}
	tenant := tenantID.String()
	tx, err := s.beginAuthorityTransaction(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	st := s.groupStoreFor(tx)
	st.who = a
	if err := s.lockAuthority(ctx, tx); err != nil {
		return out, err
	}
	system := stateOf(a).IsSystem()
	if !system {
		if _, _, err := s.accountCap(ctx, st, a, ident.RootUsersDelete); err != nil {
			return out, err
		}
	}
	reason := strings.TrimSpace(r.Reason)
	key := reservationKey(r.Name)
	holds, err := holdFilter(r.Holds, releasableHolds)
	switch {
	case err != nil:
		return out, err
	case key == nil && len(r.Holds) == 0:
		return out, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("name"))
	case reason == "":
		return out, errmodel.E(errmodel.CodeMissingReason)
	}
	q := db.New(tx)
	if err := q.NameClaimsLockAll(ctx, tenant); err != nil {
		return out, err
	}
	now := s.namingNow()
	var rows []db.NameReservationsRow
	if key == nil {
		rows, err = q.NameReservations(ctx, db.NameReservationsParams{PendingUntil: s.pendingHoldEnd(), TenantID: tenant, Now: now, Holds: holds, PageLimit: math.MaxInt64})
		if err != nil {
			return out, err
		}
	} else {
		// One name, whatever holds it: an account's, current or deleted, is
		// refused.
		claim, err := q.NameReservations(ctx, db.NameReservationsParams{PendingUntil: s.pendingHoldEnd(), TenantID: tenant, Now: now, Key: key,
			Holds: holdNames(reservationHolds), PageLimit: 1})
		if err != nil {
			return out, err
		}
		taken, err := q.NameClaimTaken(ctx, db.NameClaimTakenParams{TenantID: tenant, Key: *key, AtTime: now})
		if err != nil {
			return out, err
		}
		if len(claim) == 0 && taken || len(claim) > 0 && claim[0].Hold == string(iam.NameHoldDeleted) {
			return out, iam.ErrNameHeldByAccount
		}
		for _, row := range claim {
			if slices.Contains(holds, row.Hold) {
				rows = append(rows, row)
			}
		}
	}
	by := subjectUserID(a)
	checked := map[string]bool{}
	var keys []string
	var events []iam.Event
	for _, row := range rows {
		res := reservationOf(row)
		// A former name is its live owner's: release it only from an owner
		// the caller outranks.
		if res.Hold == iam.NameHoldFormer && !system && (by == nil || *by != res.OwnerID) && !checked[res.OwnerID] {
			if err := s.requireAccount(ctx, st, a, res.OwnerID, ident.RootUsersDelete, false); err != nil {
				return iam.NameReleaseResult{}, err
			}
			checked[res.OwnerID] = true
		}
		out.Released = append(out.Released, res)
		keys = append(keys, row.Key)
		// A purged or pending owner has no account row to name the tenant.
		e := userEvent(iam.EventUsernameReleased, res.OwnerID)
		e.TenantID, e.Previous, e.Reason = tenantID, res.Name, reason
		events = append(events, e)
	}
	if r.DryRun || len(keys) == 0 {
		return out, nil
	}
	if _, err := q.NameReservationsRelease(ctx, db.NameReservationsReleaseParams{TenantID: tenant, Keys: keys}); err != nil {
		return iam.NameReleaseResult{}, err
	}
	if err := st.record(ctx, events...); err != nil {
		return iam.NameReleaseResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return iam.NameReleaseResult{}, err
	}
	return out, nil
}

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/cursor"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
	"github.com/open-rails/authkit/internal/ops"
)

// Account reads. They take no identity: the host is the trust boundary, and
// httpapi gates its read routes with root:users:read.

// User returns one account. Soft-deleted accounts are excluded unless opts
// include ops.IncludeDeleted(); a miss is iam.ErrUserNotFound.
func (s *Engine) User(ctx context.Context, ref iam.UserRef, opts ...ops.Option) (iam.User, error) {
	if _, err := s.tenantID(ctx); err != nil {
		return iam.User{}, err
	}
	o, err := ops.Resolve("User", opts, ops.KindIncludeDeleted)
	if err != nil {
		return iam.User{}, err
	}
	if err := s.requirePG(); err != nil {
		return iam.User{}, err
	}
	value := ref.Value()
	if value == "" {
		return iam.User{}, iam.ErrUserNotFound
	}
	var r db.User
	switch ref.Key() {
	case iam.UserKeyID:
		if !isUUID(value) {
			return iam.User{}, iam.ErrUserNotFound
		}
		r, err = s.q.TenantUserByID(ctx, db.TenantUserByIDParams{TenantID: s.tenantKey(ctx), ID: value})
	case iam.UserKeyEmail:
		if value = contact.NormalizeEmail(value); value == "" {
			return iam.User{}, iam.ErrUserNotFound
		}
		r, err = s.q.UserByEmail(ctx, db.UserByEmailParams{TenantID: s.tenantKey(ctx), Email: value})
	case iam.UserKeyPhone:
		if value = contact.NormalizePhone(value); value == "" {
			return iam.User{}, iam.ErrUserNotFound
		}
		r, err = s.q.UserByPhone(ctx, db.UserByPhoneParams{TenantID: s.tenantKey(ctx), Phone: &value})
	case iam.UserKeyUsername:
		r, err = s.q.UserByUsername(ctx, db.UserByUsernameParams{TenantID: s.tenantKey(ctx), Key: naming.Key(value)})
	default:
		return iam.User{}, iam.ErrUserNotFound
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.User{}, iam.ErrUserNotFound
	}
	if err != nil {
		return iam.User{}, err
	}
	if r.DeletedAt != nil && !o.IncludeDeleted {
		return iam.User{}, iam.ErrUserNotFound
	}
	return publicUser(&r, time.Now()), nil
}

// Users returns the accounts among ids, deleted ones included; unknown ids are
// absent. It is privileged: it carries contact details.
func (s *Engine) Users(ctx context.Context, ids []string) (map[string]iam.User, error) {
	out := map[string]iam.User{}
	ids = uuidsOnly(ids)
	if len(ids) == 0 {
		return out, nil
	}
	if err := s.requirePG(); err != nil {
		return nil, err
	}
	now := time.Now()
	err := inBatches(ids, func(batch []string) error {
		rows, err := s.q.TenantUsersByIDs(ctx, db.TenantUsersByIDsParams{TenantID: s.tenantKey(ctx), Ids: batch})
		if err != nil {
			return err
		}
		for i := range rows {
			out[rows[i].ID] = publicUser(&rows[i], now)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PublicUsers returns what others may see of ids. A deleted account is a
// tombstone; a banned one is returned normally (a ban is an access decision,
// not a visibility one); unknown ids are absent.
func (s *Engine) PublicUsers(ctx context.Context, ids []string) (map[string]iam.PublicUser, error) {
	return s.publicUsers(ctx, s.readQueries(), ids)
}

func (s *Engine) publicUsers(ctx context.Context, queries *db.Queries, ids []string) (map[string]iam.PublicUser, error) {
	out := map[string]iam.PublicUser{}
	ids = uuidsOnly(ids)
	if len(ids) == 0 {
		return out, nil
	}
	if err := s.requirePG(); err != nil {
		return nil, err
	}
	err := inBatches(ids, func(batch []string) error {
		rows, err := queries.IdentityPublicUsersByIDs(ctx, db.IdentityPublicUsersByIDsParams{TenantID: s.tenantKey(ctx), Ids: batch})
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.DeletedAt != nil {
				out[r.ID] = iam.PublicUser{ID: r.ID, Deleted: true, PublicMetadata: map[string]any{}}
				continue
			}
			out[r.ID] = iam.PublicUser{ID: r.ID, Username: deref(r.Username), CreatedAt: utcTime(r.CreatedAt), PublicMetadata: publicMetadata(r.PublicMetadata)}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// uuidsOnly is ids' distinct UUIDs.
func uuidsOnly(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); isUUID(id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// Sessions lists the account's live refresh sessions on this issuer.
func (s *Engine) Sessions(ctx context.Context, userID string) ([]iam.Session, error) {
	if err := s.requireTenantUser(ctx, s.q, userID); err != nil {
		return nil, err
	}
	if !isUUID(strings.TrimSpace(userID)) {
		return nil, iam.ErrUserNotFound
	}
	if s.pg == nil {
		return nil, nil
	}
	rows, err := s.q.SessionsListByUser(ctx, db.SessionsListByUserParams{UserID: strings.TrimSpace(userID), Issuer: s.cfg.Issuer})
	if err != nil {
		return nil, err
	}
	out := make([]iam.Session, 0, len(rows))
	for _, r := range rows {
		out = append(out, iam.Session{ID: r.ID, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt, UserAgent: r.UserAgent, IP: r.IpAddr})
	}
	return out, nil
}

// HasUsableMFA reports whether the account has 2FA enabled with a factor.
func (s *Engine) HasUsableMFA(ctx context.Context, userID string) (bool, error) {
	if err := s.requirePG(); err != nil {
		return false, err
	}
	held, err := s.q.MFAUsable(ctx, userID)
	if err != nil || held {
		return held, err
	}
	required, err := s.userRequiresMFA(ctx, s.pg, userID)
	if err != nil || !required {
		return false, err
	}
	return s.policyMFAEnrolled(ctx, s.pg, userID)
}

// userCursor is ListUsers' keyset position: the last row's sort value and id,
// bound to the sort it was produced under.
type userCursor struct {
	Sort  iam.UserSort `json:"s"`
	Desc  bool         `json:"d"`
	Value *string      `json:"v,omitempty"`
	ID    string       `json:"i"`
}

type userSortSpec struct {
	sort      iam.UserSort
	col       string
	cast      string
	timestamp bool
	lastLogin bool
}

var userSortSpecs = map[iam.UserSort]userSortSpec{
	"":                    {sort: iam.UserSortCreatedAt, col: "u.created_at", cast: "timestamptz", timestamp: true},
	iam.UserSortCreatedAt: {sort: iam.UserSortCreatedAt, col: "u.created_at", cast: "timestamptz", timestamp: true},
	iam.UserSortLastLogin: {sort: iam.UserSortLastLogin, col: "COALESCE(ls.last_login, u.last_login)", cast: "timestamptz", timestamp: true, lastLogin: true},
	iam.UserSortUsername:  {sort: iam.UserSortUsername, col: "u.username", cast: "text"},
	iam.UserSortEmail:     {sort: iam.UserSortEmail, col: "u.email", cast: "public.citext"},
}

func (sp userSortSpec) parseCursorValue(val *string) (time.Time, bool) {
	if val == nil {
		return time.Time{}, true
	}
	if sp.timestamp {
		return parseCursorTimestamp(*val)
	}
	return time.Time{}, utf8.ValidString(*val) && !strings.ContainsRune(*val, 0)
}

func (sp userSortSpec) keysetPredicate(c userCursor, cursorTS time.Time, cmp string, arg func(any) string) string {
	id := arg(c.ID) + "::uuid"
	if c.Value == nil {
		return "(" + sp.col + " IS NULL AND u.id " + cmp + " " + id + ")"
	}
	var v string
	if sp.timestamp {
		v = arg(cursorTS) + "::timestamptz"
	} else {
		v = arg(*c.Value) + "::" + sp.cast
	}
	return "(" + sp.col + " " + cmp + " " + v + " OR (" + sp.col + " = " + v + " AND u.id " + cmp + " " + id + ") OR " + sp.col + " IS NULL)"
}

func (sp userSortSpec) selectExpr() string {
	if sp.timestamp {
		return sp.col
	}
	return sp.col + "::text"
}

func (sp userSortSpec) scanCursor(rows pgx.Rows, desc bool) (userCursor, error) {
	c := userCursor{Sort: sp.sort, Desc: desc}
	if sp.timestamp {
		var ts *time.Time
		if err := rows.Scan(&c.ID, &ts); err != nil {
			return c, err
		}
		if ts != nil {
			v := ts.UTC().Format(time.RFC3339Nano)
			c.Value = &v
		}
		return c, nil
	}
	err := rows.Scan(&c.ID, &c.Value)
	return c, err
}

// ListUsers is the user directory: search, status, root-role and entitlement
// filters, keyset-paged. NULL sort values come last in either direction. Each
// entry carries its root role and, with q.WithEntitlements, its entitlements;
// q.Total counts every match.
func (s *Engine) ListUsers(ctx context.Context, q iam.UserQuery) (iam.ListPage[iam.UserEntry], error) {
	page := iam.ListPage[iam.UserEntry]{Items: []iam.UserEntry{}}
	if err := s.requirePG(); err != nil {
		return page, err
	}
	tenant, err := s.tenantID(ctx)
	if err != nil {
		return page, err
	}
	spec, ok := userSortSpecs[q.Sort]
	if !ok {
		return page, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("sort"))
	}
	q.Sort = spec.sort
	var where []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	where = append(where, "u.tenant_id="+arg(tenant.String())+"::uuid")
	switch q.Status {
	case iam.UserStatusLive:
		where = append(where, "u.deleted_at IS NULL")
	case iam.UserStatusActive:
		where = append(where, "u.deleted_at IS NULL", "NOT ban_in_force(u.banned, u.banned_until)")
	case iam.UserStatusBanned:
		where = append(where, "u.deleted_at IS NULL", "ban_in_force(u.banned, u.banned_until)")
	case iam.UserStatusDeleted:
		where = append(where, "u.deleted_at IS NOT NULL")
	case iam.UserStatusAny:
	default:
		return page, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("status"))
	}
	if role := q.RootRole; !role.IsZero() {
		if role.Persona() != iam.RootPersona() {
			return page, fmt.Errorf("root role filter %q is not a root role: %w", role, iam.ErrRoleNotAssignable)
		}
		where = append(where, `EXISTS (SELECT 1 FROM group_user_roles r JOIN permission_groups g ON g.id=r.permission_group_id
 WHERE r.user_id=u.id AND g.persona='root' AND r.role=`+arg(role.String())+`)`)
	}
	if role := q.TenantRole; !role.IsZero() {
		if role.Persona() != iam.TenantPersona() {
			return page, fmt.Errorf("tenant role filter %q is not a tenant role: %w", role, iam.ErrRoleNotAssignable)
		}
		where = append(where, `EXISTS (SELECT 1 FROM group_user_roles r JOIN permission_groups g ON g.id=r.permission_group_id
 WHERE r.user_id=u.id AND g.persona='tenant' AND g.id=u.tenant_id AND r.role=`+arg(role.String())+`)`)
	}
	if search := strings.TrimSpace(q.Search); search != "" {
		where = append(where, userSearch(search, tenant.String(), arg))
	}
	if ent := strings.TrimSpace(q.Entitlement); ent != "" {
		holders := s.entitlementHoldersFn()
		if holders == nil {
			return page, errmodel.ErrEntitlementFilterUnavailable
		}
		subjects, err := holders(ctx, ent)
		if err != nil {
			return page, fmt.Errorf("authkit: entitlement filter provider failed: %w", err)
		}
		where = append(where, "u.id = ANY("+arg(uuidsOnly(subjects))+"::uuid[])")
	}
	filters, filterArgs := len(where), len(args)
	cmp, dir := ">", "ASC"
	if q.Desc {
		cmp, dir = "<", "DESC"
	}
	var cursorVal *userCursor
	var cursorTS time.Time
	if q.Page.Cursor != "" {
		var c userCursor
		if err := cursor.Decode(q.Page.Cursor, &c); err != nil || c.Sort != spec.sort || c.Desc != q.Desc || !isUUID(c.ID) {
			return page, cursor.Invalid()
		}
		ts, valid := spec.parseCursorValue(c.Value)
		if !valid {
			return page, cursor.Invalid()
		}
		cursorTS, cursorVal = ts, &c
		if !spec.lastLogin {
			where = append(where, spec.keysetPredicate(c, cursorTS, cmp, arg))
		}
	}
	if q.Total {
		// The count ignores the keyset: it is taken before the cursor filter.
		n, err := s.countUsers(ctx, where[:filters], args[:filterArgs])
		if err != nil {
			return page, err
		}
		page.Total = &n
	}
	limit := q.Page.PageLimit()
	// The filters, sort column and keyset are built at runtime, so this query
	// only pages ids; the rows come from TenantUsersByIDs, the one user projection.
	var keys []userCursor
	if spec.lastLogin {
		keys, err = s.listUsersByLastLogin(ctx, where[:filters], args[:filterArgs], cursorVal, cursorTS, cmp, dir, q.Desc, limit)
		if err != nil {
			return page, err
		}
	} else {
		sql := `SELECT u.id::text, ` + spec.selectExpr() + ` FROM users u WHERE ` + strings.Join(append([]string{"TRUE"}, where...), " AND ") +
			` ORDER BY ` + spec.col + ` ` + dir + ` NULLS LAST, u.id ` + dir + ` LIMIT ` + arg(limit+1)
		rows, err := s.readPool().Query(ctx, sql, args...)
		if err != nil {
			return page, err
		}
		for rows.Next() {
			c, err := spec.scanCursor(rows, q.Desc)
			if err != nil {
				rows.Close()
				return page, err
			}
			keys = append(keys, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return page, err
		}
	}
	if len(keys) > limit {
		keys = keys[:limit]
		page.Next = cursor.Encode(keys[limit-1])
	}
	if len(keys) == 0 {
		return page, nil
	}
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.ID
	}
	found, err := s.readQueries().TenantUsersByIDs(ctx, db.TenantUsersByIDsParams{TenantID: tenant.String(), Ids: ids})
	if err != nil {
		return page, err
	}
	byID := make(map[string]*db.User, len(found))
	for i := range found {
		byID[found[i].ID] = &found[i]
	}
	now := time.Now()
	users := make([]iam.User, 0, len(keys))
	for _, k := range keys {
		if u := byID[k.ID]; u != nil { // absent when purged between the two reads
			users = append(users, publicUser(u, now))
		}
	}
	page.Items, err = s.userEntries(ctx, s.readGroupStore(), s.readQueries(), users, q.WithEntitlements)
	return page, err
}

// userSearch is ListUsers' search predicate, every branch indexed. Three or
// more characters match within the username's key (the search's key), email
// or phone, a shorter search their start (pg_trgm GIN); a uuid matches the
// account; a linked sign-in matches exactly on its subject, or its provider
// email or username in any case.
func userSearch(search, tenant string, arg func(any) string) string {
	pattern, key := likeEscaper.Replace(search)+"%", likeEscaper.Replace(naming.Key(search))+"%"
	if utf8.RuneCountInString(search) >= 3 {
		pattern, key = "%"+pattern, "%"+key
	}
	t, p, s := arg(tenant)+"::uuid", arg(pattern)+"::text", arg(search)+"::text"
	branches := []string{
		"SELECT c.owner_id FROM name_claims c WHERE c.tenant_id = " + t + " AND c.canonical AND c.key LIKE " + arg(key) + "::text",
		"SELECT u2.id FROM users u2 WHERE u2.tenant_id = " + t + " AND u2.email::text ILIKE " + p,
		"SELECT u2.id FROM users u2 WHERE u2.tenant_id = " + t + " AND u2.phone_number ILIKE " + p,
		"SELECT l.user_id FROM user_providers l WHERE l.tenant_id = " + t + " AND (l.subject = " + s +
			" OR lower(l.email_at_provider) = lower(" + s + ") OR lower(l.profile->>'username') = lower(" + s + "))",
	}
	if isUUID(search) {
		branches = append(branches, "SELECT "+arg(search)+"::uuid")
	}
	return "u.id IN (" + strings.Join(branches, " UNION ") + ")"
}

// likeEscaper makes a search literal in a LIKE pattern.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// parseCursorTimestamp parses a ListUsers timestamp cursor value: RFC3339Nano
// (emitted now) or PostgreSQL's timestamptz::text formats (legacy cursors).
func parseCursorTimestamp(v string) (time.Time, bool) {
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999-07:00:00",
	} {
		if ts, err := time.Parse(layout, v); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

// UserEntry is one account, deleted ones included, as the user directory
// lists it, entitlements included.
func (s *Engine) UserEntry(ctx context.Context, userID string) (iam.UserEntry, error) {
	u, err := s.User(ctx, iam.UserByID(userID), ops.IncludeDeleted())
	if err != nil {
		return iam.UserEntry{}, err
	}
	out, err := s.userEntries(ctx, s.groupStore(), s.q, []iam.User{u}, true)
	if err != nil {
		return iam.UserEntry{}, err
	}
	return out[0], nil
}

// userEntries adds each account's root role and, when asked, entitlements.
func (s *Engine) userEntries(ctx context.Context, st *permissionGroupStore, q *db.Queries, users []iam.User, withEntitlements bool) ([]iam.UserEntry, error) {
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	roles, err := s.rootRolesFrom(ctx, st, ids)
	if err != nil {
		return nil, err
	}
	tenantRoles, err := s.tenantRolesFrom(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	var ents map[string][]string
	if withEntitlements {
		if ents, err = s.entitlementsOf(ctx, ids); err != nil {
			return nil, err
		}
	}
	out := make([]iam.UserEntry, len(users))
	for i, u := range users {
		out[i] = iam.UserEntry{User: u, Entitlements: ents[u.ID]}
		if role := roles[u.ID]; !role.IsZero() {
			out[i].RootRole = &role
		}
		if role := tenantRoles[u.ID]; !role.IsZero() {
			out[i].TenantRole = &role
		}
		if withEntitlements && out[i].Entitlements == nil {
			out[i].Entitlements = []string{}
		}
	}
	return out, nil
}

// listUsersByLastLogin drives sort=last_login from user_login_state's
// (tenant_id, last_login DESC, user_id DESC) index and appends users without a
// user_login_state row (NULLS LAST) only once the signed-in prefix is exhausted.
func (s *Engine) listUsersByLastLogin(ctx context.Context, baseWhere []string, baseArgs []any, cur *userCursor, cursorTS time.Time, cmp, dir string, desc bool, limit int) ([]userCursor, error) {
	var keys []userCursor
	need := limit + 1
	if cur == nil || cur.Value != nil {
		w := append([]string{"ls.tenant_id = $1::uuid"}, baseWhere...)
		a := append([]any(nil), baseArgs...)
		arg := func(v any) string {
			a = append(a, v)
			return fmt.Sprintf("$%d", len(a))
		}
		if cur != nil && cur.Value != nil {
			v := arg(cursorTS) + "::timestamptz"
			id := arg(cur.ID) + "::uuid"
			w = append(w, "((ls.last_login, ls.user_id) "+cmp+" ("+v+", "+id+"))")
		}
		sql := `SELECT u.id::text, ls.last_login FROM user_login_state ls JOIN users u ON u.id = ls.user_id WHERE ` +
			strings.Join(w, " AND ") + ` ORDER BY ls.last_login ` + dir + `, ls.user_id ` + dir + ` LIMIT ` + arg(need)
		rows, err := s.readPool().Query(ctx, sql, a...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var ts time.Time
			if err := rows.Scan(&id, &ts); err != nil {
				rows.Close()
				return nil, err
			}
			v := ts.UTC().Format(time.RFC3339Nano)
			keys = append(keys, userCursor{Sort: iam.UserSortLastLogin, Desc: desc, ID: id, Value: &v})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(keys) >= need {
		return keys, nil
	}
	rem := need - len(keys)
	w := append([]string(nil), baseWhere...)
	w = append(w, `NOT EXISTS (SELECT 1 FROM user_login_state ls WHERE ls.user_id = u.id)`)
	a := append([]any(nil), baseArgs...)
	arg := func(v any) string {
		a = append(a, v)
		return fmt.Sprintf("$%d", len(a))
	}
	if cur != nil && cur.Value == nil {
		w = append(w, "u.id "+cmp+" "+arg(cur.ID)+"::uuid")
	}
	sql := `SELECT u.id::text FROM users u WHERE ` + strings.Join(w, " AND ") +
		` ORDER BY u.id ` + dir + ` LIMIT ` + arg(rem)
	rows, err := s.readPool().Query(ctx, sql, a...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		keys = append(keys, userCursor{Sort: iam.UserSortLastLogin, Desc: desc, ID: id})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// countUsers counts the accounts matching where, a conjunction over args.
func (s *Engine) countUsers(ctx context.Context, where []string, args []any) (int, error) {
	var n int
	err := s.readPool().QueryRow(ctx, `SELECT count(*) FROM users u WHERE `+strings.Join(append([]string{"TRUE"}, where...), " AND "), args...).Scan(&n)
	return n, err
}

// entitlementsOf asks the entitlements provider for ids' entitlements.
func (s *Engine) entitlementsOf(ctx context.Context, ids []string) (map[string][]string, error) {
	fn := s.entitlementsFn()
	if fn == nil {
		return nil, nil
	}
	ents, err := fn(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("authkit: entitlements provider: %w", err)
	}
	return ents, nil
}

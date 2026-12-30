package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
	"github.com/open-rails/authkit/internal/ops"
)

// newAccount is one account row to create: a registration, an import row or a
// bootstrap user. normalizeImportUserInput validates it.
type newAccount struct {
	ID             string // empty: a new one; a pending sign-up's is the id its name is held for
	Email          string
	PhoneNumber    string
	Username       string
	EmailVerified  bool
	PhoneVerified  bool
	Banned         bool
	BannedAt       *time.Time // nil on a ban: unknown
	BannedUntil    *time.Time
	BanReason      *string
	BannedBy       *string
	PublicMetadata        map[string]any
	PasswordHash          string
	HashAlgo              string
	PasswordResetRequired bool
}

// importUsersChunkSize bounds rows per transaction.
const importUsersChunkSize = 1000

// importChunkAttempts bounds retries of a chunk that lost a provider link to
// a concurrent writer; each retry sees the winner and rejects that row.
const importChunkAttempts = 3

// importRejection rejects one import row with its reason.
type importRejection iam.ImportReason

func (r importRejection) Error() string { return string(r) }

var (
	errImportInvalidID           = importRejection(iam.ImportInvalidID)
	errImportInvalidText         = importRejection(iam.ImportInvalidText)
	errImportInvalidPasswordHash = importRejection(iam.ImportInvalidPasswordHash)
	errImportInvalidBan          = importRejection(iam.ImportInvalidBan)
	errImportInvalidProvider     = importRejection(iam.ImportInvalidProvider)
	errImportInvalidDeletedAt    = importRejection(iam.ImportInvalidDeletedAt)
	errImportProviderRaced       = errors.New("authkit: import lost a provider link to a concurrent writer")
)

// importRow is one validated ImportUsers row and, once its chunk commits, its
// outcome.
type importRow struct {
	idx       int
	id        string // declared, or generated for an insert
	declared  bool
	in        newAccount
	email     *string
	phone     *string
	requested string       // the row's own username
	username  string       // the name it is inserted with: requested, or <requested>-<n>
	name      string       // the username's claim key
	held      iam.NameHold // what holds requested, when another claim does
	metadata  string       // public metadata
	createdAt *time.Time   // nil: unknown
	updatedAt time.Time
	lastLogin *time.Time
	language  *string
	deletedAt *time.Time
	providers []iam.ProviderLink
	out       iam.ImportRow
	// What a merge did to an existing account, once its chunk commits.
	banned       bool
	revoked      []revokedSession
	revokeReason authflow.SessionRevokeReason
}

type importKey struct {
	match iam.ImportMatch
	value string
}

// providerKey is an external identity: user_providers' (issuer, subject).
type providerKey struct{ issuer, subject string }

// keys lists the identifiers that find the row's account, in match priority
// order. A row with an ID is that account or a new one: its name finds none.
func (p *importRow) keys() []importKey {
	var out []importKey
	if p.declared {
		out = append(out, importKey{iam.ImportMatchID, p.id})
	}
	if p.email != nil {
		out = append(out, importKey{iam.ImportMatchEmail, strings.ToLower(*p.email)})
	}
	if p.phone != nil {
		out = append(out, importKey{iam.ImportMatchPhone, *p.phone})
	}
	if p.declared {
		return out
	}
	return append(out, p.nameKey())
}

func (p *importRow) nameKey() importKey { return importKey{iam.ImportMatchUsername, p.name} }

func importRejected(idx int, reason iam.ImportReason) iam.ImportRow {
	return iam.ImportRow{Index: idx, Status: iam.ImportRejected, Reason: reason}
}

// ImportUsers bulk-imports accounts (target: 500k+ rows) as a host operation.
// Rows are validated in Go, then each chunk runs in one transaction: find the
// accounts its rows name, insert the rest with one multi-row INSERT, store
// their password hashes, and merge where asked. A row sharing an identifier
// with an earlier row of the batch is that row's account; a row with an ID is
// identified by it, never by its name, and a new one whose name is held takes
// <name>-<n> (nameImportRows). A row whose identifiers name two accounts is
// rejected. Matching is never proof: only an id binds a row for a merge.
// Addresses import unverified.
func (s *Engine) ImportUsers(ctx context.Context, rows []iam.ImportUser, opts iam.ImportOptions, options ...ops.Option) (iam.ImportResult, error) {
	if err := noOptions("ImportUsers", options); err != nil {
		return iam.ImportResult{}, err
	}
	merge := false
	switch opts.OnConflict {
	case "", iam.ImportSkip:
	case iam.ImportMerge:
		merge = true
	default:
		return iam.ImportResult{}, fmt.Errorf("authkit: unknown import conflict mode %q", opts.OnConflict)
	}
	res := iam.ImportResult{Rows: make([]iam.ImportRow, len(rows))}
	if len(rows) == 0 {
		return res, nil
	}
	if _, err := s.tenantID(ctx); err != nil {
		return iam.ImportResult{}, err
	}
	type duplicate struct {
		idx int
		of  *importRow
		by  iam.ImportMatch
	}
	var prepared []*importRow
	var dups []duplicate
	first := map[importKey]*importRow{}
	linked := map[providerKey]bool{}
	deletions := false
	for i, in := range rows {
		res.Rows[i].Index = i
		p, err := s.prepareImportRow(i, in)
		if err != nil {
			res.Rows[i] = importRejected(i, importRejectReason(err))
			continue
		}
		var of *importRow
		var by iam.ImportMatch
		conflict := false
		for _, k := range p.keys() {
			if f, ok := first[k]; ok {
				if of == nil {
					of, by = f, k.match
				} else if f != of {
					conflict = true
				}
			}
		}
		held := false
		for _, l := range p.providers {
			held = held || linked[providerKey{l.Issuer, l.Subject}]
		}
		switch {
		case conflict:
			res.Rows[i] = importRejected(i, iam.ImportIdentifierConflict)
		case of != nil:
			dups = append(dups, duplicate{i, of, by})
		case held:
			res.Rows[i] = importRejected(i, iam.ImportProviderAlreadyLinked)
		default:
			// Every row's name: a later row without an ID naming it is this
			// row's account.
			first[p.nameKey()] = p
			for _, k := range p.keys() {
				first[k] = p
			}
			for _, l := range p.providers {
				linked[providerKey{l.Issuer, l.Subject}] = true
			}
			deletions = deletions || p.deletedAt != nil
			prepared = append(prepared, p)
		}
	}
	// A deleted row starts the account lifecycle, which needs River.
	var client *river.Client[pgx.Tx]
	var err error
	if deletions {
		if client, err = s.deletionRiver(); err != nil {
			return iam.ImportResult{}, err
		}
	}
	for start := 0; start < len(prepared) && err == nil; start += importUsersChunkSize {
		chunk := prepared[start:min(start+importUsersChunkSize, len(prepared))]
		for attempt := 1; ; attempt++ {
			err = s.importChunk(ctx, chunk, merge, client, opts.ReservedUsernameKeys)
			if !errors.Is(err, errImportProviderRaced) || attempt == importChunkAttempts {
				break
			}
		}
	}
	if err == nil {
		err = s.importBannedBy(ctx, prepared)
	}
	for _, p := range prepared {
		res.Rows[p.idx] = p.out
	}
	for _, d := range dups {
		switch {
		case d.of.out.Status == "":
		case d.of.out.UserID == "":
			res.Rows[d.idx] = importRejected(d.idx, iam.ImportDuplicateInBatch)
		default:
			res.Rows[d.idx] = iam.ImportRow{Index: d.idx, UserID: d.of.out.UserID, MatchedBy: d.by, Status: iam.ImportSkipped, Reason: iam.ImportDuplicateInBatch}
		}
	}
	for _, r := range res.Rows {
		switch r.Status {
		case iam.ImportInserted:
			res.Inserted++
			if r.Username != "" {
				res.Renamed++
			}
		case iam.ImportSkipped:
			res.Skipped++
		case iam.ImportMerged:
			res.Merged++
		case iam.ImportRejected:
			res.Rejected++
		}
	}
	return res, err
}

func (s *Engine) prepareImportRow(idx int, in iam.ImportUser) (*importRow, error) {
	if !validImportText(in) {
		return nil, errImportInvalidText
	}
	acct := newAccount{Email: in.Email, PhoneNumber: in.Phone, Username: in.Username, PublicMetadata: in.PublicMetadata}
	now := time.Now()
	if b := in.Ban; b != nil {
		by := strings.TrimSpace(deref(b.By))
		// A ban as it stood began by now and not before the account (a
		// merge also checks the creation it leaves), or when nobody recorded.
		if b.At != nil && (b.At.IsZero() || b.At.After(now) || in.CreatedAt != nil && b.At.Before(*in.CreatedAt)) || by != "" && !isUUID(by) {
			return nil, errImportInvalidBan
		}
		acct.Banned, acct.BannedAt, acct.BannedUntil, acct.BanReason = true, utcTime(b.At), b.Until, nullable(strings.TrimSpace(deref(b.Reason)))
		if by != "" {
			by = strings.ToLower(by)
			acct.BannedBy = &by
		}
	}
	if h := in.PasswordHash; h != nil {
		acct.PasswordHash, acct.HashAlgo = strings.TrimSpace(h.Hash), string(h.Algo)
		acct.PasswordResetRequired = in.PasswordResetRequired
		if acct.HashAlgo == "" || acct.PasswordHash == "" && h.Algo != iam.HashLegacyResetRequired ||
			validatePasswordHashForStorage(acct.PasswordHash, acct.HashAlgo) != nil {
			return nil, errImportInvalidPasswordHash
		}
	}
	email, phone, username, _, metadata, err := s.normalizeImportUserInput(acct)
	if err != nil {
		return nil, err
	}
	updatedAt := now.UTC()
	if in.UpdatedAt != nil {
		updatedAt = in.UpdatedAt.UTC()
	}
	p := &importRow{idx: idx, in: acct, email: email, phone: phone, requested: username, username: username, name: naming.Key(username),
		metadata: metadata, createdAt: utcTime(in.CreatedAt), updatedAt: updatedAt, lastLogin: utcTime(in.LastLogin)}
	language, err := authflow.NormalizePreferredLanguage(in.PreferredLanguage)
	if err != nil {
		return nil, err
	}
	p.language = nullable(language)
	if in.DeletedAt != nil {
		// A merge also checks the creation it leaves (mergeImportRow).
		if in.DeletedAt.After(now) || in.CreatedAt != nil && in.DeletedAt.Before(*in.CreatedAt) {
			return nil, errImportInvalidDeletedAt
		}
		p.deletedAt = utcTime(in.DeletedAt)
	}
	issuers := map[string]bool{}
	for _, l := range in.Providers {
		l.Issuer, l.Subject, l.Provider, l.Email = strings.TrimSpace(l.Issuer), strings.TrimSpace(l.Subject), strings.TrimSpace(l.Provider), strings.TrimSpace(l.Email)
		// user_providers holds one identity per account and issuer. Wallets
		// import only as ImportSolanaLinks reservations.
		if l.Issuer == "" || l.Subject == "" || issuers[l.Issuer] || l.Provider == solanaProviderSlug || strings.HasPrefix(l.Issuer, "solana:") {
			return nil, errImportInvalidProvider
		}
		issuers[l.Issuer] = true
		p.providers = append(p.providers, l)
	}
	if id := strings.TrimSpace(in.ID); id != "" {
		if !isUUID(id) {
			return nil, errImportInvalidID
		}
		p.id, p.declared = strings.ToLower(id), true
	} else if p.id, err = newUUIDV7String(); err != nil {
		return nil, err
	}
	return p, nil
}

// importChunk imports one chunk in one transaction. Outcomes stand only once
// it commits; on error every row of the chunk is left unreported.
func (s *Engine) importChunk(ctx context.Context, chunk []*importRow, merge bool, client *river.Client[pgx.Tx], reserved map[string]struct{}) (err error) {
	for _, p := range chunk {
		p.banned, p.revoked = false, nil
		p.username, p.name, p.held = p.requested, naming.Key(p.requested), ""
	}
	defer func() {
		if err != nil {
			for _, p := range chunk {
				p.out, p.banned, p.revoked = iam.ImportRow{Index: p.idx}, false, nil
			}
		}
	}()
	tx, err := s.beginAuthorityTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	st := s.groupStoreFor(tx)
	st.who = iam.SystemIdentity()
	q := db.New(tx)
	// A merged ban or deletion is an authority change to an existing
	// account: its lock precedes every name and account lock.
	if merge && slices.ContainsFunc(chunk, func(p *importRow) bool { return p.in.Banned || p.deletedAt != nil }) {
		if err = s.lockAuthority(ctx, tx); err != nil {
			return err
		}
	}
	names := make([]string, len(chunk))
	var bound []string
	for i, p := range chunk {
		names[i] = p.name
		if merge && p.declared {
			bound = append(bound, p.id)
		}
	}
	// The accounts a merge may change are locked first: no account row is
	// locked after a tenant's names. Then every name of the tenant, one lock
	// however large the chunk, so a matched-free name stays free until the
	// insert while other tenants' claims go on. Expired aliases are dropped so
	// they neither match nor block.
	if len(bound) > 0 {
		if err = q.ImportLockAccounts(ctx, db.ImportLockAccountsParams{TenantID: s.tenantKey(ctx), Ids: bound}); err != nil {
			return err
		}
	}
	if err = q.NameClaimsLockAll(ctx, s.tenantKey(ctx)); err != nil {
		return err
	}
	if err = q.ImportReleaseAliases(ctx, db.ImportReleaseAliasesParams{TenantID: s.tenantKey(ctx), Keys: names, Now: s.namingNow()}); err != nil {
		return err
	}
	fresh, err := s.resolveImportRows(ctx, st, chunk, merge, client)
	if err != nil {
		return err
	}
	if fresh, err = s.rejectHeldProviders(ctx, q, fresh); err != nil {
		return err
	}
	if fresh, err = s.nameImportRows(ctx, q, fresh, reserved); err != nil {
		return err
	}
	inserted, err := s.insertImportRows(ctx, q, fresh)
	if err != nil {
		return err
	}
	var raced, passwords, providers []*importRow
	for _, p := range fresh {
		if !inserted[p.id] {
			raced = append(raced, p)
			continue
		}
		p.out = iam.ImportRow{Index: p.idx, UserID: p.id, Status: iam.ImportInserted}
		if p.held != "" {
			p.out.Username, p.out.NameHold = p.username, p.held
		}
		if p.in.HashAlgo != "" {
			passwords = append(passwords, p)
		}
		if len(p.providers) > 0 {
			providers = append(providers, p)
		}
	}
	if len(raced) > 0 {
		// A concurrent writer took an identifier after the match: match again.
		left, err := s.resolveImportRows(ctx, st, raced, merge, client)
		if err != nil {
			return err
		}
		for _, p := range left {
			p.out = importRejected(p.idx, iam.ImportIdentifierConflict)
		}
	}
	if err = s.insertImportPasswords(ctx, q, passwords); err != nil {
		return err
	}
	if err = s.insertImportProviders(ctx, q, providers); err != nil {
		return err
	}
	for _, p := range fresh {
		if inserted[p.id] && p.deletedAt != nil {
			// As the system's DeleteUsers would have: deleted_by stays NULL.
			if _, err = s.createAccountDeletion(ctx, tx, client, p.id, nil); err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	for _, p := range chunk {
		s.logRevokedSessions(ctx, p.out.UserID, p.revoked, string(p.revokeReason))
	}
	return nil
}

type importHit struct {
	match   iam.ImportMatch
	userID  string
	deleted bool
	missing bool         // a name no account holds: a purged account's, or a pending sign-up's
	hold    iam.NameHold // a name's: what holds it
}

// resolveImportRows finds the accounts rows name, records the outcome of every
// matched or conflicting row (merging where bound), and returns the rows that
// name no account.
func (s *Engine) resolveImportRows(ctx context.Context, st *permissionGroupStore, rows []*importRow, merge bool, client *river.Client[pgx.Tx]) ([]*importRow, error) {
	hits, err := s.importHits(ctx, db.New(st.q), rows)
	if err != nil {
		return nil, err
	}
	var fresh []*importRow
	for _, p := range rows {
		var found []importHit
		for _, k := range p.keys() {
			if h, ok := hits[k]; ok {
				found = append(found, h)
			}
		}
		if len(found) == 0 {
			// A row with an ID takes another name when its own is held, unless
			// the hold is its own: the name of the purged account it was.
			h, held := hits[p.nameKey()]
			switch {
			case !p.declared || !held:
			case h.userID == p.id && h.missing:
				p.out = iam.ImportRow{Index: p.idx, UserID: p.id, MatchedBy: iam.ImportMatchID, Status: iam.ImportSkipped, Reason: iam.ImportDeleted}
				continue
			default:
				p.held = h.hold
			}
			fresh = append(fresh, p)
			continue
		}
		top := found[0]
		// Only the id binds: the row's other identifiers are the source
		// system's word, which an attacker may have forged there.
		bound := top.match == iam.ImportMatchID
		conflict := p.declared && !bound
		for _, h := range found {
			conflict = conflict || h.userID != top.userID
		}
		skipped := iam.ImportRow{Index: p.idx, UserID: top.userID, MatchedBy: top.match, Status: iam.ImportSkipped, Reason: iam.ImportAlreadyExists}
		switch {
		case top.missing:
			p.out = importRejected(p.idx, iam.ImportUsernameUnavailable)
		case conflict:
			p.out = importRejected(p.idx, iam.ImportIdentifierConflict)
		case top.deleted:
			skipped.Reason = iam.ImportDeleted
			p.out = skipped
		case !merge:
			p.out = skipped
		case !bound:
			skipped.Reason = iam.ImportUnboundMatch
			p.out = skipped
		default:
			err := st.savepoint(ctx, func() error { return s.mergeImportRow(ctx, st, client, p, top.userID) })
			if err != nil {
				p.banned, p.revoked = false, nil
				var rejected importRejection
				if code := errmodel.CodeOf(err); !errors.As(err, &rejected) && (code == "" || code == errmodel.CodeInternalError) {
					return nil, err
				}
				p.out = importRejected(p.idx, importRejectReason(err))
				continue
			}
			p.out = iam.ImportRow{Index: p.idx, UserID: top.userID, MatchedBy: top.match, Status: iam.ImportMerged}
		}
	}
	return fresh, nil
}

// importHits reads, in four queries, every account the rows' identifiers
// name: by id, email, phone, and canonical name or live alias.
func (s *Engine) importHits(ctx context.Context, q *db.Queries, rows []*importRow) (map[importKey]importHit, error) {
	var ids, emails, phones, names []string
	for _, p := range rows {
		if p.declared {
			ids = append(ids, p.id)
		}
		if p.email != nil {
			emails = append(emails, strings.ToLower(*p.email))
		}
		if p.phone != nil {
			phones = append(phones, *p.phone)
		}
		names = append(names, p.name)
	}
	// ImportHitsByID, Email and Phone rows share one shape.
	out := map[importKey]importHit{}
	add := func(match iam.ImportMatch, r db.ImportHitsByIDRow) {
		out[importKey{match, r.Key}] = importHit{match: match, userID: r.UserID, deleted: r.Deleted, missing: r.Missing}
	}
	if len(ids) > 0 {
		hits, err := q.ImportHitsByID(ctx, db.ImportHitsByIDParams{TenantID: s.tenantKey(ctx), Ids: ids})
		if err != nil {
			return nil, err
		}
		for _, r := range hits {
			add(iam.ImportMatchID, r)
		}
	}
	if len(emails) > 0 {
		hits, err := q.ImportHitsByEmail(ctx, db.ImportHitsByEmailParams{TenantID: s.tenantKey(ctx), Emails: emails})
		if err != nil {
			return nil, err
		}
		for _, r := range hits {
			add(iam.ImportMatchEmail, db.ImportHitsByIDRow(r))
		}
	}
	if len(phones) > 0 {
		hits, err := q.ImportHitsByPhone(ctx, db.ImportHitsByPhoneParams{TenantID: s.tenantKey(ctx), Phones: phones})
		if err != nil {
			return nil, err
		}
		for _, r := range hits {
			add(iam.ImportMatchPhone, db.ImportHitsByIDRow(r))
		}
	}
	held, err := q.ImportHitsByName(ctx, db.ImportHitsByNameParams{PendingUntil: s.pendingHoldEnd(), TenantID: s.tenantKey(ctx), Keys: names, Now: s.namingNow()})
	if err != nil {
		return nil, err
	}
	for _, r := range held {
		out[importKey{iam.ImportMatchUsername, r.Key}] = importHit{match: iam.ImportMatchUsername, userID: r.UserID,
			deleted: r.Deleted, missing: r.Missing, hold: iam.NameHold(r.Hold)}
	}
	return out, nil
}

// importSuffixes bounds the suffixes nameImportRows tries for one name, in
// windows of importSuffixWindow.
const (
	importSuffixes     = 10000
	importSuffixWindow = 32
)

// nameImportRows gives each new row whose name is held, by a claim or an
// earlier row of the chunk, the first free <name>-<n> outside the host's
// reserved keys, trimming the name so it fits. Only a row with an ID is
// renamed: the name of a row without one is its identifier, so its claim
// matched it. The chunk holds its tenant's names. A row no suffix frees is
// rejected and left out.
func (s *Engine) nameImportRows(ctx context.Context, q *db.Queries, rows []*importRow, reserved map[string]struct{}) ([]*importRow, error) {
	taken := map[string]bool{}
	var pending []*importRow
	for _, p := range rows {
		if p.declared && p.held == "" && taken[p.name] {
			p.held = iam.NameHoldCurrent // an earlier row's account
		}
		if p.held != "" {
			pending = append(pending, p)
			continue
		}
		taken[p.name] = true
	}
	var claimed []string
	for start := 1; len(pending) > 0 && start <= importSuffixes; start += importSuffixWindow {
		var keys []string
		for _, p := range pending {
			for n := start; n < start+importSuffixWindow; n++ {
				keys = append(keys, naming.Key(suffixedName(p.requested, n)))
			}
		}
		live, err := q.ImportNamesHeld(ctx, db.ImportNamesHeldParams{TenantID: s.tenantKey(ctx), Keys: keys, Now: s.namingNow()})
		if err != nil {
			return nil, err
		}
		for _, k := range live {
			taken[k] = true
		}
		next := pending[:0]
		for _, p := range pending {
			n := start
			for ; n < start+importSuffixWindow; n++ {
				key := naming.Key(suffixedName(p.requested, n))
				if _, held := reserved[key]; !held && !taken[key] {
					break
				}
			}
			if n == start+importSuffixWindow {
				next = append(next, p)
				continue
			}
			p.username = suffixedName(p.requested, n)
			p.name = naming.Key(p.username)
			taken[p.name] = true
			claimed = append(claimed, p.name)
		}
		pending = next
	}
	if len(claimed) > 0 {
		// A lapsed reservation of a new name is no claim, but its row is in
		// the way.
		if err := q.ImportReleaseAliases(ctx, db.ImportReleaseAliasesParams{TenantID: s.tenantKey(ctx), Keys: claimed, Now: s.namingNow()}); err != nil {
			return nil, err
		}
	}
	if len(pending) == 0 {
		return rows, nil
	}
	out := rows[:0:0]
	for _, p := range rows {
		if slices.Contains(pending, p) {
			p.out = importRejected(p.idx, iam.ImportUsernameUnavailable)
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// suffixedName is name-n, name trimmed so it fits an import's length.
func suffixedName(name string, n int) string {
	suffix := "-" + strconv.Itoa(n)
	return name[:min(len(name), naming.MaxImportLength-len(suffix))] + suffix
}

// mergeImportRow merges a row into the live account its id names: public
// metadata, the earlier creation time, the later last login, a language the
// account lacks, the row's providers and a password the account lacks; then
// the row's ban and deletion, each as of its own instant. Identity, contacts
// and verification stay as they are, and no ban or deletion is lifted or
// altered. A ban or deletion before the creation the merge leaves rejects the
// row.
func (s *Engine) mergeImportRow(ctx context.Context, st *permissionGroupStore, client *river.Client[pgx.Tx], p *importRow, userID string) error {
	q := db.New(st.q)
	created, err := q.ImportMergeUser(ctx, db.ImportMergeUserParams{TenantID: s.tenantKey(ctx),
		ID: userID, PublicMetadata: []byte(p.metadata), CreatedAt: p.createdAt, LastLogin: p.lastLogin,
		PreferredLanguage: p.language,
	})
	if err != nil {
		return err
	}
	if created != nil && p.in.BannedAt != nil && p.in.BannedAt.Before(*created) {
		return errImportInvalidBan
	}
	if created != nil && p.deletedAt != nil && p.deletedAt.Before(*created) {
		return errImportInvalidDeletedAt
	}
	for _, l := range p.providers {
		if _, err := s.linkProviderByIssuer(ctx, q, userID, l.Issuer, l.Provider, l.Subject, nullable(l.Email)); err != nil {
			return err
		}
	}
	if p.in.HashAlgo != "" {
		n, err := q.ImportMergePassword(ctx, db.ImportMergePasswordParams{TenantID: s.tenantKey(ctx), UserID: userID, PasswordHash: p.in.PasswordHash, HashAlgo: p.in.HashAlgo, ResetRequired: p.in.PasswordResetRequired})
		if err != nil {
			return err
		}
		if p.in.PasswordResetRequired && n > 0 {
			if _, err := q.SessionsRevokePasswordByUser(ctx, db.SessionsRevokePasswordByUserParams{UserID: userID, Issuers: s.accountIssuers()}); err != nil {
				return err
			}
		}
	}
	tx, ok := st.q.(pgx.Tx)
	if !ok {
		return errors.New("authkit: import merge outside its transaction")
	}
	if err := s.mergeImportBan(ctx, st, tx, p, userID); err != nil {
		return err
	}
	return s.mergeImportDeletion(ctx, st, tx, client, p, userID)
}

// mergeImportBan imposes the row's ban, as Ban would have at its start, when
// it is in force and the account has none in force.
func (s *Engine) mergeImportBan(ctx context.Context, st *permissionGroupStore, tx pgx.Tx, p *importRow, userID string) error {
	b := p.in
	if !banInForce(b.Banned, b.BannedUntil, time.Now()) {
		return nil
	}
	q := db.New(tx)
	if inForce, err := q.UserBanInForce(ctx, userID); err != nil || inForce {
		return err
	}
	if err := s.refuseSubjectOwnerLoss(ctx, st, iam.UserSubject(userID)); err != nil {
		return err
	}
	// banned_by is importBannedBy's, once every chunk has committed.
	if err := q.UserBan(ctx, db.UserBanParams{ID: userID, BannedAt: b.BannedAt, BannedUntil: b.BannedUntil, BanReason: b.BanReason}); err != nil {
		return err
	}
	if err := s.revokeMergedCredentials(ctx, st, tx, p, userID, authflow.SessionRevokeReasonBanned); err != nil {
		return err
	}
	p.banned = true
	banned := userEvent(iam.EventUserBanned, userID)
	banned.Reason, banned.Until = deref(b.BanReason), utcTime(b.BannedUntil)
	// A ban of unknown start is dated when recorded.
	if b.BannedAt != nil {
		banned.OccurredAt = b.BannedAt.UTC()
	}
	return st.record(ctx, banned)
}

// mergeImportDeletion deletes the live account as the system's DeleteUsers
// would have at the row's DeletedAt: the recovery window runs from it.
func (s *Engine) mergeImportDeletion(ctx context.Context, st *permissionGroupStore, tx pgx.Tx, client *river.Client[pgx.Tx], p *importRow, userID string) error {
	if p.deletedAt == nil {
		return nil
	}
	if err := s.refuseSubjectOwnerLoss(ctx, st, iam.UserSubject(userID)); err != nil {
		return err
	}
	if err := s.revokeMergedCredentials(ctx, st, tx, p, userID, authflow.SessionRevokeReasonSoftDeleted); err != nil {
		return err
	}
	if err := db.New(tx).ImportSoftDeleteUser(ctx, db.ImportSoftDeleteUserParams{TenantID: s.tenantKey(ctx), ID: userID, DeletedAt: p.deletedAt}); err != nil {
		return err
	}
	deleted := userEvent(iam.EventUserDeleted, userID)
	deleted.OccurredAt = *p.deletedAt
	if err := st.record(ctx, deleted); err != nil {
		return err
	}
	_, err := s.createAccountDeletion(ctx, tx, client, userID, nil)
	return err
}

// revokeMergedCredentials retires the account's sessions, device keys and
// personal tokens and what it issued, as a ban or deletion does.
func (s *Engine) revokeMergedCredentials(ctx context.Context, st *permissionGroupStore, tx pgx.Tx, p *importRow, userID string, reason authflow.SessionRevokeReason) error {
	revoked, err := s.revokeCredentialsTx(ctx, tx, userID)
	if err != nil {
		return err
	}
	if len(revoked) > 0 {
		p.revoked, p.revokeReason = append(p.revoked, revoked...), reason
	}
	return s.revokeCredentialsOf(ctx, st, userID)
}

// importUserColumns is one users row for ImportInsertUsers, keyed by column.
// Addresses import unverified.
type importUserColumns struct {
	ID                string          `json:"id"`
	Email             *string         `json:"email"`
	PhoneNumber       *string         `json:"phone_number"`
	Username          string          `json:"username"`
	Banned            bool            `json:"banned"`
	BannedAt          *time.Time      `json:"banned_at"`
	BannedUntil       *time.Time      `json:"banned_until"`
	BanReason         *string         `json:"ban_reason"`
	PublicMetadata    json.RawMessage `json:"public_metadata"`
	CreatedAt         *time.Time      `json:"created_at"`
	UpdatedAt         *time.Time      `json:"updated_at"`
	LastLogin         *time.Time      `json:"last_login"`
	PreferredLanguage *string         `json:"preferred_language"`
	DeletedAt         *time.Time      `json:"deleted_at"`
}

// importBannedBy records who banned the inserted rows and the merged bans,
// once every chunk has committed, so a banner imported later in the batch
// counts too.
func (s *Engine) importBannedBy(ctx context.Context, rows []*importRow) error {
	arg := db.ImportSetBannedByParams{TenantID: s.tenantKey(ctx)}
	for _, p := range rows {
		if (p.out.Status == iam.ImportInserted || p.banned) && p.in.BannedBy != nil {
			arg.UserIds, arg.BannedBy = append(arg.UserIds, p.out.UserID), append(arg.BannedBy, *p.in.BannedBy)
		}
	}
	if len(arg.UserIds) == 0 {
		return nil
	}
	return s.q.ImportSetBannedBy(ctx, arg)
}

// insertImportRows inserts rows in one statement, claims the names of those
// that landed and returns their ids; a row losing a uniqueness race to
// another writer does not land.
func (s *Engine) insertImportRows(ctx context.Context, q *db.Queries, rows []*importRow) (map[string]bool, error) {
	inserted := map[string]bool{}
	if len(rows) == 0 {
		return inserted, nil
	}
	cols := make([]importUserColumns, len(rows))
	for i, r := range rows {
		cols[i] = importUserColumns{
			ID: r.id, Email: r.email, PhoneNumber: r.phone, Username: r.username,
			Banned: r.in.Banned, BannedAt: pgTime(r.in.BannedAt), BannedUntil: pgTime(r.in.BannedUntil), BanReason: r.in.BanReason,
			PublicMetadata: json.RawMessage(r.metadata), CreatedAt: pgTime(r.createdAt), UpdatedAt: pgTime(&r.updatedAt),
			LastLogin: pgTime(r.lastLogin), PreferredLanguage: r.language, DeletedAt: pgTime(r.deletedAt),
		}
	}
	users, err := json.Marshal(cols)
	if err != nil {
		return nil, err
	}
	ids, err := q.ImportInsertUsers(ctx, db.ImportInsertUsersParams{TenantID: s.tenantKey(ctx), Users: users})
	if err != nil {
		return nil, err
	}
	claims := db.ImportClaimNamesParams{TenantID: s.tenantKey(ctx)}
	for _, id := range ids {
		inserted[id] = true
	}
	for _, r := range rows {
		if inserted[r.id] {
			claims.Keys, claims.Names, claims.OwnerIds = append(claims.Keys, r.name), append(claims.Names, r.username), append(claims.OwnerIds, r.id)
		}
	}
	if len(claims.Keys) == 0 {
		return inserted, nil
	}
	return inserted, q.ImportClaimNames(ctx, claims)
}

// insertImportPasswords stores the validated hashes of freshly inserted rows.
func (s *Engine) insertImportPasswords(ctx context.Context, q *db.Queries, rows []*importRow) error {
	if len(rows) == 0 {
		return nil
	}
	arg := db.ImportInsertPasswordsParams{TenantID: s.tenantKey(ctx)}
	for _, r := range rows {
		arg.UserIds = append(arg.UserIds, r.id)
		arg.PasswordHashes = append(arg.PasswordHashes, r.in.PasswordHash)
		arg.HashAlgos = append(arg.HashAlgos, r.in.HashAlgo)
		arg.ResetRequireds = append(arg.ResetRequireds, r.in.PasswordResetRequired)
	}
	return q.ImportInsertPasswords(ctx, arg)
}

// rejectHeldProviders rejects the rows naming an identity some account holds,
// verified or not, and returns the rest.
func (s *Engine) rejectHeldProviders(ctx context.Context, q *db.Queries, rows []*importRow) ([]*importRow, error) {
	arg := db.ImportHeldProvidersParams{TenantID: s.tenantKey(ctx)}
	for _, p := range rows {
		for _, l := range p.providers {
			arg.Issuers, arg.Subjects = append(arg.Issuers, l.Issuer), append(arg.Subjects, l.Subject)
		}
	}
	if len(arg.Issuers) == 0 {
		return rows, nil
	}
	found, err := q.ImportHeldProviders(ctx, arg)
	if err != nil {
		return nil, err
	}
	held := map[providerKey]bool{}
	for _, k := range found {
		held[providerKey{k.Issuer, k.Subject}] = true
	}
	var out []*importRow
	for _, p := range rows {
		ok := true
		for _, l := range p.providers {
			ok = ok && !held[providerKey{l.Issuer, l.Subject}]
		}
		if ok {
			out = append(out, p)
		} else {
			p.out = importRejected(p.idx, iam.ImportProviderAlreadyLinked)
		}
	}
	return out, nil
}

// insertImportProviders links the providers of freshly inserted rows. An
// identity a concurrent writer took since rejectHeldProviders fails the chunk
// with errImportProviderRaced, to be retried.
func (s *Engine) insertImportProviders(ctx context.Context, q *db.Queries, rows []*importRow) error {
	arg := db.ImportInsertProvidersParams{TenantID: s.tenantKey(ctx)}
	for _, p := range rows {
		for _, l := range p.providers {
			arg.UserIds, arg.Issuers, arg.Subjects = append(arg.UserIds, p.id), append(arg.Issuers, l.Issuer), append(arg.Subjects, l.Subject)
			arg.ProviderSlugs, arg.EmailsAtProvider = append(arg.ProviderSlugs, l.Provider), append(arg.EmailsAtProvider, l.Email)
		}
	}
	if len(arg.UserIds) == 0 {
		return nil
	}
	n, err := q.ImportInsertProviders(ctx, arg)
	if err != nil {
		return err
	}
	if n != int64(len(arg.UserIds)) {
		return errImportProviderRaced
	}
	return nil
}

func utcTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// pgTime is t as a timestamptz parameter stores it: UTC, truncated to the
// microsecond, so its JSON text converts exactly.
func pgTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC().Truncate(time.Microsecond)
	return &u
}

// importRejectReason is a row's reject reason: its import rejection or
// validation code, else the error text.
func importRejectReason(err error) iam.ImportReason {
	var r importRejection
	if errors.As(err, &r) {
		return iam.ImportReason(r)
	}
	if code := errmodel.CodeOf(err); code != "" {
		return iam.ImportReason(code)
	}
	return iam.ImportReason(err.Error())
}

// validImportText reports whether every text field of in, public metadata included,
// is valid UTF-8. The JSON bulk insert would store invalid bytes as U+FFFD.
func validImportText(in iam.ImportUser) bool {
	texts := []string{in.ID, in.Email, in.Phone, in.Username, in.PreferredLanguage}
	if in.PasswordHash != nil {
		texts = append(texts, in.PasswordHash.Hash, string(in.PasswordHash.Algo))
	}
	if in.Ban != nil {
		texts = append(texts, deref(in.Ban.Reason), deref(in.Ban.By))
	}
	for _, l := range in.Providers {
		texts = append(texts, l.Issuer, l.Subject, l.Provider, l.Email)
	}
	for _, t := range texts {
		if !utf8.ValidString(t) {
			return false
		}
	}
	return validUTF8Value(in.PublicMetadata)
}

// validUTF8Value reports whether every string in v, a JSON-shaped value,
// and every map key is valid UTF-8.
func validUTF8Value(v any) bool {
	switch v := v.(type) {
	case string:
		return utf8.ValidString(v)
	case map[string]any:
		for k, e := range v {
			if !utf8.ValidString(k) || !validUTF8Value(e) {
				return false
			}
		}
	case []any:
		for _, e := range v {
			if !validUTF8Value(e) {
				return false
			}
		}
	}
	return true
}

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
	policy "github.com/open-rails/authkit/naming"
)

func (s *Engine) namingNow() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// Name claims hold usernames, their former-name aliases and pending sign-ups'
// names, keyed by naming.Key and spelled as written.

// lockNameClaims shares the tenant's name lock and takes the keys' own. Any
// account row the transaction locks is locked before it.
func (s *Engine) lockNameClaims(ctx context.Context, q db.DBTX, keys ...string) error {
	return db.New(q).NameClaimsLock(ctx, db.NameClaimsLockParams{TenantID: s.tenantKey(ctx), Keys: keys})
}

// holdName holds name for a pending sign-up until expires, owned by owner,
// the account it becomes; a name held otherwise is ErrUsernameInUse.
func (s *Engine) holdName(ctx context.Context, name, owner string, expires time.Time) error {
	n, err := s.q.NameClaimHold(ctx, db.NameClaimHoldParams{TenantID: s.tenantKey(ctx), Key: naming.Key(name), Name: name, OwnerID: owner, ExpiresAt: expires, AtTime: s.namingNow()})
	if err == nil && n == 0 {
		return iam.ErrUsernameInUse
	}
	return err
}

// releaseName frees owner's hold on name, if it is still a hold.
func (s *Engine) releaseName(ctx context.Context, name, owner string) error {
	return s.q.NameClaimRelease(ctx, db.NameClaimReleaseParams{TenantID: s.tenantKey(ctx), Key: naming.Key(name), OwnerID: owner})
}

// claimCanonicalName makes name id's username claim: a new one, or id's own
// respelled or taken back.
func (s *Engine) claimCanonicalName(ctx context.Context, q db.DBTX, name, id string, now time.Time) error {
	err := db.New(q).NameClaimCanonical(ctx, db.NameClaimCanonicalParams{TenantID: s.tenantKey(ctx), Key: naming.Key(name), Name: name, OwnerID: id, AtTime: now})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "name_claims_pkey" {
		return mapUserUniqueViolation(err)
	}
	return err
}

// renameNameClaim requires the account row locked by its caller. Both names
// are locked, in lock order, before either claim changes, so opposite renames
// do not deadlock.
func (s *Engine) renameNameClaim(ctx context.Context, q db.DBTX, id, oldName, newName string, now time.Time) error {
	if err := s.lockNameClaims(ctx, q, naming.Key(oldName), naming.Key(newName)); err != nil {
		return err
	}
	if oldName != "" {
		err := db.New(q).NameClaimRetire(ctx, db.NameClaimRetireParams{TenantID: s.tenantKey(ctx), Key: naming.Key(oldName), OwnerID: id, ExpiresAt: policy.FormerNameExpiry(now)})
		if err != nil {
			return err
		}
	}
	return s.claimCanonicalName(ctx, q, newName, id, now)
}

// releaseDeletedNames reserves the names of an account being purged, whose
// row its caller holds locked, until naming.DeletedNameExpiry of its
// deletion: its username and any reservation it held without an end. Its
// former names keep their own expiry.
func (s *Engine) releaseDeletedNames(ctx context.Context, q db.DBTX, id, name string, deleted time.Time) error {
	held, err := db.New(q).NameClaimAliasesByUser(ctx, db.NameClaimAliasesByUserParams{TenantID: s.tenantKey(ctx), OwnerID: id, AtTime: s.namingNow()})
	if err != nil {
		return err
	}
	keys := []string{naming.Key(name)}
	for _, a := range held {
		if a.ExpiresAt == nil {
			keys = append(keys, naming.Key(a.Name))
		}
	}
	if err := s.lockNameClaims(ctx, q, keys...); err != nil {
		return err
	}
	return db.New(q).NameClaimsRetireOwner(ctx, db.NameClaimsRetireOwnerParams{TenantID: s.tenantKey(ctx), OwnerID: id, ExpiresAt: policy.DeletedNameExpiry(deleted)})
}

// resolveUsername resolves current names and unexpired aliases directly to UUID.
func (s *Engine) resolveUsername(ctx context.Context, q *db.Queries, name string) (iam.NameResolution, error) {
	if err := s.requirePG(); err != nil {
		return iam.NameResolution{}, err
	}
	row, err := q.ResolveUsername(ctx, db.ResolveUsernameParams{TenantID: s.tenantKey(ctx), Key: naming.Key(name), AtTime: s.namingNow()})
	return iam.NameResolution{ID: row.ID, CanonicalName: row.CanonicalName, IsAlias: row.IsAlias, AliasExpiresAt: row.ExpiresAt}, err
}

// ResolveUsername resolves a current username or live alias of a live account.
func (s *Engine) ResolveUsername(ctx context.Context, name string) (iam.NameResolution, error) {
	r, err := s.resolveUsername(ctx, s.readQueries(), name)
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.NameResolution{}, iam.ErrUserNotFound
	}
	return r, err
}

// CheckUsername reports whether a new account could take name: the username
// policy, then any claim on it (a canonical name, a live alias, a purged
// account's reservation, a pending sign-up's hold), then NameAdmission.
// A claim answers ErrUsernameInUse and nothing about its owner.
func (s *Engine) CheckUsername(ctx context.Context, name string) error {
	return s.checkUsername(ctx, s.q, name)
}

func (s *Engine) checkUsername(ctx context.Context, q *db.Queries, name string) error {
	name = strings.TrimSpace(name)
	if err := naming.Validate(name); err != nil {
		return err
	}
	if err := s.requirePG(); err != nil {
		return err
	}
	taken, err := q.NameClaimTaken(ctx, db.NameClaimTakenParams{TenantID: s.tenantKey(ctx), Key: naming.Key(name), AtTime: s.namingNow()})
	if err != nil {
		return err
	}
	if taken {
		return iam.ErrUsernameInUse
	}
	return s.admitName(ctx, iam.NameAdmissionRequest{RequestedName: name, Operation: iam.NameCreate})
}

func (s *Engine) admitName(ctx context.Context, request iam.NameAdmissionRequest) error {
	if s.nameAdmission == nil {
		return nil
	}
	if err := s.nameAdmission(ctx, request); err != nil {
		return fmt.Errorf("%w: %w", errmodel.ErrNameAdmissionRefused, err)
	}
	return nil
}
func (s *Engine) UserNamingState(ctx context.Context, id string) (naming.State, error) {
	if err := s.requirePG(); err != nil {
		return naming.State{}, err
	}
	last, err := s.q.UserLastRenamedAt(ctx, id)
	if err != nil {
		return naming.State{}, err
	}
	return s.userNamingState(ctx, id, last)
}

func (s *Engine) userNamingState(ctx context.Context, id string, lastRenamedAt *time.Time) (naming.State, error) {
	if err := s.requirePG(); err != nil {
		return naming.State{}, err
	}
	now := s.namingNow()
	state := naming.NewState(lastRenamedAt, now)
	aliases, err := s.q.NameClaimAliasesByUser(ctx, db.NameClaimAliasesByUserParams{TenantID: s.tenantKey(ctx), OwnerID: id, AtTime: now})
	if err != nil {
		return state, err
	}
	for _, a := range aliases {
		state.Aliases = append(state.Aliases, naming.Alias{Name: a.Name, ExpiresAt: a.ExpiresAt})
	}
	return state, nil
}

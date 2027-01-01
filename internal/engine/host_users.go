package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/contact"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/naming"
)

// Account records: the engine's working row (db.User, from sqlc), its public
// projection, the internal lookups the flows use, the login account gate and
// username renames.

// publicUser projects r. An expired temporary ban is no ban: it is
// ExpiredBan, not Ban.
func publicUser(r *db.User, now time.Time) iam.User {
	tenant, _ := iam.ParseTenantID(r.TenantID)
	u := iam.User{
		ID: r.ID, TenantID: tenant, Email: nullable(deref(r.Email)), Phone: nullable(deref(r.PhoneNumber)), Username: deref(r.Username),
		EmailVerified: r.EmailVerified, PhoneVerified: r.PhoneVerified, PreferredLanguage: nullable(deref(r.PreferredLanguage)),
		MFARequired: r.MfaRequired,
		CreatedAt:   r.CreatedAt, UpdatedAt: r.UpdatedAt, LastLogin: r.LastLogin, DeletedAt: r.DeletedAt,
		PublicMetadata: publicMetadata(r.PublicMetadata),
	}
	if r.Banned {
		ban := &iam.BanState{At: r.BannedAt, Until: r.BannedUntil, Reason: nullable(deref(r.BanReason)), By: nullable(deref(r.BannedBy))}
		if banInForce(r.Banned, r.BannedUntil, now) {
			u.Ban = ban
		} else {
			u.ExpiredBan = ban
		}
	}
	return u
}

// banInForce is the schema's ban_in_force on columns already read: a ban
// exists while banned is set (users_ban_chk), and an expired temporary ban
// is none.
func banInForce(banned bool, bannedUntil *time.Time, now time.Time) bool {
	return banned && (bannedUntil == nil || bannedUntil.After(now))
}

// accessRefused is user_banned for a deleted account or a ban in force, with
// the ban's end, else nil.
func accessRefused(deletedAt *time.Time, banned bool, bannedUntil *time.Time) error {
	if deletedAt != nil {
		bannedUntil = nil
	} else if !banInForce(banned, bannedUntil, time.Now()) {
		return nil
	}
	return errmodel.E(errmodel.CodeUserBanned, errmodel.WithDetails(errmodel.BanEnd{Until: utcTime(bannedUntil)}))
}

// publicMetadata decodes a public_metadata column, an object by constraint.
func publicMetadata(raw []byte) map[string]any {
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Engine) getUserByEmail(ctx context.Context, email string) (*db.User, error) {
	r, err := s.q.UserByEmail(ctx, db.UserByEmailParams{TenantID: s.tenantKey(ctx), Email: email})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Engine) getUserByUsername(ctx context.Context, username string) (*db.User, error) {
	resolution, err := s.resolveUsername(ctx, s.q, username)
	if err != nil {
		return nil, err
	}
	return s.getUserByID(ctx, resolution.ID)
}

func (s *Engine) getUserByID(ctx context.Context, id string) (*db.User, error) {
	r, err := s.q.TenantUserByID(ctx, db.TenantUserByIDParams{TenantID: s.tenantKey(ctx), ID: id})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ensureUserAccess is the login and refresh gate: not soft-deleted, no ban in
// force.
func (s *Engine) ensureUserAccess(_ context.Context, u *db.User) error {
	if u == nil {
		return authflow.ErrProofMismatch
	}
	return accessRefused(u.DeletedAt, u.Banned, u.BannedUntil)
}

// mapUserUniqueViolation turns a users-table unique violation into the typed
// conflict the identifier's flows already speak (#326): the race loser of a
// check-then-insert gets username_in_use / email_in_use / phone_in_use, never
// a raw 23505.
func mapUserUniqueViolation(err error) error {
	switch {
	case err == nil:
		return nil
	case isUniqueViolation(err, "users_username_key"), isUniqueViolation(err, "users_tenant_username_uidx"), isUniqueViolation(err, "name_claims_pkey"):
		return iam.ErrUsernameInUse
	case isUniqueViolation(err, "users_email_uidx"), isUniqueViolation(err, "users_tenant_email_uidx"):
		return iam.ErrEmailInUse
	case isUniqueViolation(err, "users_phone_number_key"), isUniqueViolation(err, "users_tenant_phone_uidx"):
		return iam.ErrPhoneInUse
	}
	return err
}

func (s *Engine) createUser(ctx context.Context, email, username string) (*db.User, error) {
	username = strings.TrimSpace(username)
	if err := naming.ValidateImport(username); err != nil {
		return nil, err
	}
	userID, err := newUUIDV7String()
	if err != nil {
		return nil, err
	}
	if err := s.admitName(ctx, iam.NameAdmissionRequest{UserID: userID, RequestedName: username, Operation: iam.NameCreate}); err != nil {
		return nil, err
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ins, err := s.qtx(tx).UserInsert(ctx, db.UserInsertParams{TenantID: s.tenantKey(ctx), ID: userID, Email: email, Username: &username, UsernameKey: naming.Key(username), AtTime: s.namingNow()})
	if err != nil {
		return nil, mapUserUniqueViolation(err)
	}
	if err := s.emitEvents(ctx, tx, iam.UserIdentity(ins.ID), userEvent(iam.EventUserRegistered, ins.ID)); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &ins, nil
}

func (s *Engine) normalizeImportUserInput(input newAccount) (email *string, phone *string, username string, bannedBy *string, publicMetadata string, err error) {
	if trimmed := strings.TrimSpace(input.Email); trimmed != "" {
		if err := contact.ValidateEmail(trimmed); err != nil {
			return nil, nil, "", nil, "", err
		}
		v := contact.NormalizeEmail(trimmed)
		email = &v
	}
	if trimmed := strings.TrimSpace(input.PhoneNumber); trimmed != "" {
		if err := contact.ValidatePhone(trimmed); err != nil {
			return nil, nil, "", nil, "", err
		}
		v := contact.NormalizePhone(trimmed)
		phone = &v
	}
	username = strings.TrimSpace(input.Username)
	if err := naming.ValidateImport(username); err != nil {
		return nil, nil, "", nil, "", err
	}
	if input.BannedBy != nil && strings.TrimSpace(*input.BannedBy) != "" {
		v := strings.TrimSpace(*input.BannedBy)
		bannedBy = &v
	}
	rawMetadata := input.PublicMetadata
	if rawMetadata == nil {
		rawMetadata = map[string]any{}
	}
	metadataJSON, err := json.Marshal(rawMetadata)
	if err != nil {
		return nil, nil, "", nil, "", err
	}
	return email, phone, username, bannedBy, string(metadataJSON), nil
}

func (s *Engine) importUser(ctx context.Context, q *db.Queries, input newAccount) (*db.User, error) {
	email, phone, username, bannedBy, publicMetadata, err := s.normalizeImportUserInput(input)
	if err != nil {
		return nil, err
	}
	userID := input.ID
	if userID == "" {
		if userID, err = newUUIDV7String(); err != nil {
			return nil, err
		}
	}
	err = q.UserImportInsert(ctx, db.UserImportInsertParams{TenantID: s.tenantKey(ctx),
		ID:             userID,
		Email:          email,
		PhoneNumber:    phone,
		Username:       &username,
		UsernameKey:    naming.Key(username),
		AtTime:         s.namingNow(),
		EmailVerified:  input.EmailVerified,
		PhoneVerified:  input.PhoneVerified,
		Banned:         input.Banned,
		BannedAt:       input.BannedAt,
		BannedUntil:    input.BannedUntil,
		BanReason:      input.BanReason,
		BannedBy:       bannedBy,
		PublicMetadata: []byte(publicMetadata),
	})
	if err != nil {
		return nil, err
	}
	row, err := q.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// Ban and account deletion retire all personal credentials atomically.
// Password changes and web-session logout use their narrower paths instead.
func (s *Engine) revokeCredentialsTx(ctx context.Context, tx pgx.Tx, userID string) ([]revokedSession, error) {
	revoked, err := revokeSessionsTx(ctx, s.qtx(tx), userID, s.accountIssuers(), nil)
	if err != nil {
		return nil, err
	}
	if _, err := s.revokeAllDeviceKeys(ctx, tx, userID); err != nil {
		return nil, err
	}
	if err := s.qtx(tx).PersonalTokensRevokeOwnedBy(ctx, userID); err != nil {
		return nil, err
	}
	return revoked, nil
}

// renameAuthority is who renames: an account itself obeys the site's rename
// policy; staff renaming another account (root:users:manage) and trusted
// imports bypass only the enabled/cooldown checks, and imports also the
// interactive username rule.
type renameAuthority uint8

const (
	normalRename renameAuthority = iota
	staffRename
	importRename
)

func (s *Engine) renameUsernameTx(ctx context.Context, tx pgx.Tx, id, username string, authority renameAuthority) error {
	username = strings.TrimSpace(username)
	q := s.qtx(tx)
	current, err := q.UserNameForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrUserNotFound
	}
	if err != nil {
		return err
	}
	oldName := deref(current.Username)
	if oldName == username {
		return nil
	}
	if authority != importRename {
		if err := s.ValidateUsername(username); err != nil {
			return err
		}
	}
	now := s.namingNow()
	if naming.Key(oldName) == naming.Key(username) {
		// A respelling keeps the claim: no former name, no cooldown.
		if err := s.admitName(ctx, iam.NameAdmissionRequest{UserID: id, SubjectID: id, CurrentName: oldName, RequestedName: username, Operation: iam.NameRename}); err != nil {
			return err
		}
		if err := s.claimCanonicalName(ctx, tx, username, id, now); err != nil {
			return err
		}
		return q.UserSetUsernameSpelling(ctx, db.UserSetUsernameSpellingParams{ID: id, Username: &username, AtTime: now})
	}
	if authority == normalRename {
		if err := naming.CheckRename(current.LastRenamedAt, now); err != nil {
			return err
		}
	}
	if err := s.admitName(ctx, iam.NameAdmissionRequest{UserID: id, SubjectID: id, CurrentName: oldName, RequestedName: username, Operation: iam.NameRename}); err != nil {
		return err
	}
	if err := s.renameNameClaim(ctx, tx, id, oldName, username, now); err != nil {
		return err
	}
	return q.UserRename(ctx, db.UserRenameParams{ID: id, Username: &username, AtTime: now})
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && strings.Contains(pgErr.ConstraintName, constraint)
}

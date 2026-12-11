package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/apikey"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/ops"
	"github.com/open-rails/authkit/verify"
)

const personalTokenMarker = "pat_"

var errPersonalTokenFresh = errors.New("personal token management requires recent authentication")

// Personal tokens reuse the opaque secret codec with a distinct fixed marker.
// Organization-key routing runs first, so a branded pat_st_ key stays a key.
func mintPersonalToken() (apikey.Minted, error) {
	m, err := apikey.Mint("")
	m.Token = personalTokenMarker + strings.TrimPrefix(m.Token, apikey.Marker(""))
	return m, err
}

func parsePersonalToken(token string) (string, string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(token), personalTokenMarker)
	if !ok {
		return "", "", false
	}
	return apikey.Parse("", apikey.Marker("")+rest)
}

func (s *Engine) personalPermission(raw string) bool {
	p := ident.Perm(raw)
	return !strings.Contains(raw, "*") && s.KnownPermission(p) &&
		!strings.Contains(raw, ":credentials:") && !s.groupSchemaOrDefault().RequiresMFA([]string{raw})
}

// personalTokenManager requires an actual live interactive session, including
// its tenant binding. A PAT cannot turn itself into another credential.
func (s *Engine) personalTokenManager(ctx context.Context, st *permissionGroupStore, who auth.Identity, fresh bool) (string, error) {
	if !config.Mounted(s.cfg, iam.RoutePersonalAccessTokens) {
		return "", errmodel.E(errmodel.CodeForbidden)
	}
	state := stateOf(who)
	session, _ := state.Session()
	if !state.IsUser() || session.SessionID == "" || session.DeviceKeyID != "" || state.Group() != "" {
		return "", iam.ErrInsufficientAuthority
	}
	userID := state.ID()
	if err := s.requireTenantUser(ctx, db.New(st.q), userID); err != nil {
		return "", err
	}
	live, signedIn, err := userLive(ctx, st.q, userID, session)
	if err != nil {
		return "", err
	}
	if !live || !signedIn {
		return "", iam.ErrSessionRevoked
	}
	if fresh {
		q := db.New(st.q)
		proof, err := q.SessionFreshSinceForUpdate(ctx, db.SessionFreshSinceForUpdateParams{UserID: userID, SessionID: session.SessionID, Issuer: s.cfg.Issuer})
		if errors.Is(err, pgx.ErrNoRows) {
			return "", iam.ErrSessionRevoked
		}
		if err != nil {
			return "", err
		}
		mfa, err := s.recoveryEnrollment(ctx, q, userID)
		if err != nil {
			return "", err
		}
		at, methods, _ := sessionFreshness(proof.FreshSince, proof.AuthMethods, proof.MfaAuthenticatedAt).AssuranceClaims(mfa)
		if !authflow.RecentSignIn(time.Unix(at, 0), methods, mfa, s.nowTime()) {
			return "", errPersonalTokenFresh
		}
	}
	return userID, nil
}

func (s *Engine) CreatePersonalAccessToken(ctx context.Context, who auth.Identity, in iam.NewPersonalAccessToken, opts ...ops.Option) (iam.PersonalAccessTokenCreated, error) {
	var out iam.PersonalAccessTokenCreated
	if err := noOptions("CreatePersonalAccessToken", opts); err != nil {
		return out, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 || len(in.Permissions) == 0 || len(in.Permissions) > 100 {
		return out, errmodel.E(errmodel.CodeInvalidRequest)
	}
	permissions := ident.Strings(in.Permissions)
	slices.Sort(permissions)
	permissions = slices.Compact(permissions)
	for _, p := range permissions {
		if !s.personalPermission(p) {
			return out, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("permissions"))
		}
	}
	now := s.nowTime()
	expires := now.Add(config.PersonalAccessTokenTTL)
	if in.ExpiresAt != nil {
		expires = in.ExpiresAt.UTC()
	}
	if !expires.After(now) || expires.After(now.Add(config.PersonalAccessTokenMaxTTL)) {
		return out, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("expires_at"))
	}
	err := s.withAuthorityMutation(ctx, who, func(st *permissionGroupStore) error {
		owner, err := s.personalTokenManager(ctx, st, who, true)
		if err != nil {
			return err
		}
		group, err := s.resolveGroup(ctx, st, iam.GroupByID(in.GroupID))
		if err != nil {
			return err
		}
		authority, err := s.identityAuthority(ctx, st, who, group)
		if err != nil {
			return err
		}
		if err := authority.requireCover(permissions); err != nil {
			return err
		}
		for range 5 {
			m, err := mintPersonalToken()
			if err != nil {
				return err
			}
			row, err := db.New(st.q).PersonalTokenInsert(ctx, db.PersonalTokenInsertParams{OwnerUserID: owner, GroupID: group.ID, Issuer: s.cfg.Issuer,
				LookupID: m.LookupID, SecretHash: m.SecretHash, Name: name, Permissions: permissions, ExpiresAt: expires})
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			out = iam.PersonalAccessTokenCreated{Token: iam.PersonalAccessToken{ID: row.ID, OwnerUserID: owner, GroupID: group.ID, Name: name,
				Permissions: ident.Perms(permissions), CreatedAt: row.CreatedAt, ExpiresAt: expires}, Secret: m.Token}
			return nil
		}
		return errors.New("personal token lookup collision")
	})
	if errors.Is(err, errPersonalTokenFresh) {
		err = s.StepUpRequired(ctx, stateOf(who).ID())
	}
	return out, err
}

func (s *Engine) ListPersonalAccessTokens(ctx context.Context, who auth.Identity, page iam.PageRequest) (iam.ListPage[iam.PersonalAccessToken], error) {
	out := iam.ListPage[iam.PersonalAccessToken]{Items: []iam.PersonalAccessToken{}}
	after, err := idCursor(page)
	if err != nil {
		return out, err
	}
	err = s.withAuthorityMutation(ctx, who, func(st *permissionGroupStore) error {
		owner, err := s.personalTokenManager(ctx, st, who, false)
		if err != nil {
			return err
		}
		rows, err := db.New(st.q).PersonalTokensByOwner(ctx, db.PersonalTokensByOwnerParams{OwnerUserID: owner, Issuer: s.cfg.Issuer, After: after, PageLimit: int64(page.PageLimit() + 1)})
		if err != nil {
			return err
		}
		items := make([]iam.PersonalAccessToken, 0, len(rows))
		for _, row := range rows {
			items = append(items, iam.PersonalAccessToken{ID: row.ID, OwnerUserID: row.OwnerUserID, GroupID: row.PermissionGroupID, Name: row.Name,
				Permissions: ident.Perms(row.Permissions), CreatedAt: row.CreatedAt, LastUsedAt: row.LastUsedAt, ExpiresAt: row.ExpiresAt, RevokedAt: row.RevokedAt})
		}
		out = idPage(items, page.PageLimit(), func(token iam.PersonalAccessToken) string { return token.ID })
		return nil
	})
	return out, err
}

func (s *Engine) RevokePersonalAccessToken(ctx context.Context, who auth.Identity, id string, opts ...ops.Option) error {
	if err := noOptions("RevokePersonalAccessToken", opts); err != nil {
		return err
	}
	err := s.withAuthorityMutation(ctx, who, func(st *permissionGroupStore) error {
		owner, err := s.personalTokenManager(ctx, st, who, true)
		if err != nil {
			return err
		}
		if !isUUID(id) {
			return errmodel.E(errmodel.CodeInvalidRequest)
		}
		return db.New(st.q).PersonalTokenRevoke(ctx, db.PersonalTokenRevokeParams{ID: id, OwnerUserID: owner, Issuer: s.cfg.Issuer})
	})
	if errors.Is(err, errPersonalTokenFresh) {
		return s.StepUpRequired(ctx, stateOf(who).ID())
	}
	return err
}

// Only this token's group is reachable. Current owner grants are intersected
// with concrete stored permissions every time; positive checks are not cached.
func (s *Engine) personalTokenAuthority(ctx context.Context, st *permissionGroupStore, out authority, id string, group groupTarget) (authority, error) {
	if !config.Mounted(s.cfg, iam.RoutePersonalAccessTokens) || !isUUID(id) {
		return out, iam.ErrInsufficientAuthority
	}
	row, err := db.New(st.q).PersonalTokenByID(ctx, db.PersonalTokenByIDParams{ID: id, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return out, iam.ErrInsufficientAuthority
	}
	if err != nil {
		return out, err
	}
	return s.personalTokenAuthorityWithRow(ctx, st, out, row.OwnerUserID, row.PermissionGroupID, row.TenantID, row.Permissions, group)
}

func (s *Engine) personalTokenAuthorityWithRow(ctx context.Context, st *permissionGroupStore, out authority, ownerUserID, permissionGroupID, tenantID string, permissions []string, group groupTarget) (authority, error) {
	if permissionGroupID != group.ID {
		return out, nil
	}
	tenant, err := iam.ParseTenantID(tenantID)
	if err != nil {
		return out, err
	}
	owner := iam.InTenant(iam.UserIdentity(ownerUserID), tenant)
	current, err := s.userAuthority(ctx, st, authority{who: owner}, ownerUserID, iam.SessionRef{}, group)
	if err != nil {
		return out, err
	}
	out.credentialGroup = group.ID
	for _, p := range permissions {
		if s.personalPermission(p) && current.covers(ident.Perm(p)) {
			out.grants = append(out.grants, p)
		}
	}
	return out, nil
}

func (s *Engine) ResolvePersonalAccessToken(ctx context.Context, token string) (iam.ResolvedPersonalAccessToken, error) {
	var out iam.ResolvedPersonalAccessToken
	lookup, secret, ok := parsePersonalToken(token)
	if !ok || !config.Mounted(s.cfg, iam.RoutePersonalAccessTokens) {
		return out, iam.ErrPersonalAccessTokenInvalid
	}
	if err := s.requirePG(); err != nil {
		return out, err
	}
	row, err := s.q.PersonalTokenByLookupID(ctx, db.PersonalTokenByLookupIDParams{LookupID: lookup, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return out, iam.ErrPersonalAccessTokenInvalid
	}
	if err != nil {
		return out, err
	}
	if !apikey.Matches(row.SecretHash, secret) {
		return out, iam.ErrPersonalAccessTokenInvalid
	}
	group := groupTarget{ID: row.PermissionGroupID, Persona: ident.Persona(row.Persona)}
	authority, err := s.personalTokenAuthorityWithRow(ctx, s.groupStore(), authority{}, row.OwnerUserID, row.PermissionGroupID, row.TenantID, row.Permissions, group)
	if errors.Is(err, iam.ErrInsufficientAuthority) || errors.Is(err, iam.ErrTwoFAEnrollmentRequired) {
		return out, iam.ErrPersonalAccessTokenInvalid
	}
	if err != nil {
		return out, err
	}
	tenant, err := iam.ParseTenantID(row.TenantID)
	if err != nil {
		return out, err
	}
	s.touchPersonalTokenAsync(row.ID)
	return iam.ResolvedPersonalAccessToken{ID: row.ID, OwnerUserID: row.OwnerUserID, TenantID: tenant,
		Group: iam.Group{ID: group.ID, Persona: group.Persona, CreatedAt: row.GroupCreatedAt}, Issuer: s.cfg.Issuer, Permissions: ident.Perms(authority.grants)}, nil
}

func (s *Engine) touchPersonalTokenAsync(id string) {
	s.touch.touch(s.nowTime(), "pat:"+id, func(ctx context.Context) {
		_ = s.q.PersonalTokenTouch(ctx, id)
	})
}

func (s *Engine) personalTokenClaims(ctx context.Context, token string) (verify.Claims, error) {
	p, err := s.ResolvePersonalAccessToken(ctx, token)
	switch {
	case errors.Is(err, iam.ErrPersonalAccessTokenInvalid):
		return verify.Claims{}, err
	case err != nil:
		return verify.Claims{}, errmodel.Internal("personal_access_token_lookup", err)
	}
	return verify.Claims{Kind: verify.TokenPersonalAccessToken, Issuer: p.Issuer, UserID: p.OwnerUserID, TenantID: p.TenantID.String(), PersonalAccessTokenID: p.ID,
		Permissions: ident.Strings(p.Permissions), Group: &verify.PermissionScope{GroupID: p.Group.ID, AuthorityIssuer: p.Issuer, Persona: p.Group.Persona}}, nil
}

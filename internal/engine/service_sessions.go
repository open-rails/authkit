package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/authflow"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/jose"
	"github.com/open-rails/authkit/internal/reqmemo"
	"github.com/open-rails/authkit/internal/secret"
	"github.com/open-rails/authkit/verify"
)

// sessionDeadline is a session's expiry from now.
func (s *Engine) sessionDeadline() *time.Time {
	deadline := time.Now().Add(config.SessionTTL)
	return &deadline
}

// insertRefreshSessionTx is the one session insert/cap operation. Its caller
// owns the account lock, admission checks, commit and post-commit audit.
func (s *Engine) insertRefreshSessionTx(ctx context.Context, q *db.Queries, userID, userAgent string, ip net.IP, authMethods []string) (string, string, *time.Time, []string, error) {
	jkt := authflow.DPoPKey(ctx)
	if jkt == "" {
		return "", "", nil, nil, errmodel.E(errmodel.CodeSenderProofRequired)
	}
	rt := secret.Token(32)
	exp := s.sessionDeadline()
	sid, err := newUUIDV7String()
	if err != nil {
		return "", "", nil, nil, err
	}
	var evicted []string
	if config.Tuned(s.cfg).SessionMaxPerUser > 0 {
		// Serializes session creation per (user, issuer), so the count, evict and
		// insert below never exceed SessionMaxPerUser under concurrent logins.
		if err := q.AdvisoryXactLock(ctx, userID+"|"+s.cfg.Issuer); err != nil {
			return "", "", nil, nil, err
		}
		evicted, err = s.enforceSessionLimitTx(ctx, q, userID, s.cfg.Issuer)
		if err != nil {
			return "", "", nil, nil, err
		}
	}
	err = q.SessionInsert(ctx, db.SessionInsertParams{ID: sid, UserID: userID, Issuer: s.cfg.Issuer, CurrentTokenHash: s.hashRefresh(rt), ExpiresAt: exp, UserAgent: nullable(userAgent), IpAddr: ipText(ip), AuthMethods: authflow.NormalizeAuthMethods(authMethods), DpopJkt: nullable(jkt)})
	return sid, rt, exp, evicted, err
}

func (s *Engine) logSessionEvictions(ctx context.Context, userID string, evicted []string) {
	reason := string(authflow.SessionRevokeReasonEvicted)
	for _, id := range evicted {
		s.logSessionRevoked(ctx, userID, id, &reason)
	}
}

// ExchangeRefreshToken rotates a refresh token: the session's user, and its
// new access and refresh tokens.
func (s *Engine) ExchangeRefreshToken(ctx context.Context, refreshToken string, ua string, ip net.IP) (userID string, session authflow.IssuedSession, err error) {
	if s.pg == nil {
		return "", authflow.IssuedSession{}, errors.New("postgres not configured")
	}
	if strings.TrimSpace(refreshToken) == "" {
		return "", authflow.IssuedSession{}, errmodel.E(errmodel.CodeInvalidToken)
	}
	h := s.hashRefresh(refreshToken)

	// Try current hash
	cur, err := s.q.SessionByCurrentTokenHash(ctx, db.SessionByCurrentTokenHashParams{TenantID: s.tenantKey(ctx), CurrentTokenHash: h, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		// No longer current: either a concurrent refresh demoted it a moment ago
		// (grace re-delivery) or it is genuine reuse (session revoke).
		return s.exchangeDemotedRefreshToken(ctx, refreshToken, h, ua, ip)
	}
	if err != nil {
		return "", authflow.IssuedSession{}, fmt.Errorf("find current refresh session: %w", err)
	}
	sid, uid := cur.ID, cur.UserID
	if err := s.refreshProof(ctx, cur.DpopJkt); err != nil {
		return "", authflow.IssuedSession{}, err
	}

	// Gate the identity and mint the new access token BEFORE rotating the refresh
	// session (issueSessionAccessToken reads the user row and MFA status once each,
	// #227; the ErrUserBanned and session-MFA gates fire at exactly this point, and
	// an ErrTwoFAEnrollmentRequired still carries the userID so the refresh handler
	// can hand back a usable enrollment token instead of a dead-end 403, #148 note b).
	//
	// Minting reads only pre-rotation state, so the token is identical either way —
	// but ordering the fallible mint first means a mint failure leaves the session
	// un-rotated and the caller's current refresh token still valid (a retry
	// succeeds), instead of stranding them on the now-"previous" token.
	accessToken, exp, err := s.issueSessionAccessToken(ctx, refreshSessionSnapshot{
		sessionID:          sid,
		userID:             uid,
		tenantID:           cur.TenantID,
		authMethods:        cur.AuthMethods,
		dpopJkt:            cur.DpopJkt,
		freshSince:         cur.FreshSince,
		mfaAuthenticatedAt: cur.MfaAuthenticatedAt,
		deletedAt:          cur.DeletedAt,
		banned:             cur.Banned,
		bannedUntil:        cur.BannedUntil,
		mfaRequired:        cur.MfaRequired,
		hasMfaSettings:     cur.HasMfaSettings,
		factorMethods:      cur.FactorMethods,
		hasPasskey:         cur.HasPasskey,
		hasGroupRoles:      cur.HasGroupRoles,
	})
	if err != nil {
		return "", authflow.IssuedSession{}, err
	}

	// Rotate and archive the consumed hash as an atomic compare-and-swap
	// conditioned on the current hash we just read (h). If 0 rows change, another
	// concurrent refresh already rotated this session (benign double-submit) or it
	// was revoked; the already-minted token is discarded and the caller is answered
	// from the grace path below — never from session revoke (losing the race is not
	// token reuse).
	//
	// The rotation also seals the successor under the token it replaces (ak#274), so
	// that a racer who presents the same predecessor an instant from now is handed
	// THIS successor rather than a second chain of its own.
	newTok := secret.Token(32)
	newHash := s.hashRefresh(newTok)
	rotated, err := s.q.SessionRotate(ctx, db.SessionRotateParams{
		NewTokenHash:             newHash,
		UserAgent:                nullable(ua),
		IpAddr:                   ipText(ip),
		ID:                       sid,
		ExpectedCurrentTokenHash: h,
		PreviousSuccessorSealed:  sealGraceSuccessor(refreshToken, newTok),
		ExpiresAt:                s.sessionDeadline(),
	})
	if err != nil {
		return "", authflow.IssuedSession{}, err
	}
	if rotated == 0 {
		return s.exchangeDemotedRefreshToken(ctx, refreshToken, h, ua, ip)
	}
	s.markActive(ctx, cur.TenantID, uid)

	return uid, authflow.IssuedSession{SessionID: sid, AccessToken: accessToken, AccessExpiresAt: exp, RefreshToken: newTok}, nil
}

// refreshProof checks a refresh request's DPoP proof against the session
// (RFC 9449 §5): a bound session's refresh proves its key; an unbound one is
// refused: every sign-in session is DPoP-bound.
func (s *Engine) refreshProof(ctx context.Context, bound *string) error {
	presented := authflow.DPoPKey(ctx)
	switch {
	case bound != nil && *bound != "":
		if presented != *bound {
			return errmodel.E(errmodel.CodeSenderProofRequired)
		}
	default:
		return errmodel.E(errmodel.CodeSenderProofRequired)
	}
	return nil
}

// exchangeDemotedRefreshToken answers a token that is no longer `current`. Two
// causes reach here and they are NOT the same event:
//
//   - A concurrent refresh of the SAME token demoted it a moment ago — a shared
//     credential file, a retried request, a response lost in flight. Inside the
//     grace window the sealed successor opens and hashes to the row's current
//     hash, which proves this exact token rotated into it. Handing that successor
//     back is re-delivery of ONE credential, not a fork: every racer converges on
//     the same token, which is why a five-way race no longer leaves four dead
//     credentials and a revoked session behind it.
//   - Anything else is reuse, and the session is revoked. A
//     stolen token replayed after the window is still caught, so the window is a
//     bounded delay in detection, never an exemption from it.
//
// Re-delivery never rotates again: every holder of one predecessor converges on
// the same successor. Older consumed hashes identify the session but cannot open
// the seal for the current successor, so advancing twice does not hide reuse.
func (s *Engine) exchangeDemotedRefreshToken(ctx context.Context, refreshToken string, h []byte, ua string, ip net.IP) (string, authflow.IssuedSession, error) {
	prev, err := s.q.SessionByHistoricalTokenHash(ctx, db.SessionByHistoricalTokenHashParams{TenantID: s.tenantKey(ctx), TokenHash: h, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		reason := "refresh_token_unknown"
		s.LogSessionFailed(ctx, "", "", &reason, ipText(ip), nullable(ua))
		return "", authflow.IssuedSession{}, errmodel.E(errmodel.CodeInvalidToken)
	}
	if err != nil {
		return "", authflow.IssuedSession{}, fmt.Errorf("find historical refresh session: %w", err)
	}
	if err := s.refreshProof(ctx, prev.DpopJkt); err != nil {
		return "", authflow.IssuedSession{}, err
	}
	successor, ok := s.graceSuccessorFor(refreshToken, prev)
	if !ok {
		s.revokeReusedSessionEnsured(ctx, prev.ID, prev.UserID)
		return "", authflow.IssuedSession{}, errmodel.E(errmodel.CodeInvalidToken)
	}
	accessToken, exp, err := s.issueSessionAccessToken(ctx, refreshSessionSnapshot{
		sessionID:          prev.ID,
		userID:             prev.UserID,
		tenantID:           prev.TenantID,
		authMethods:        prev.AuthMethods,
		dpopJkt:            prev.DpopJkt,
		freshSince:         prev.FreshSince,
		mfaAuthenticatedAt: prev.MfaAuthenticatedAt,
		deletedAt:          prev.DeletedAt,
		banned:             prev.Banned,
		bannedUntil:        prev.BannedUntil,
		mfaRequired:        prev.MfaRequired,
		hasMfaSettings:     prev.HasMfaSettings,
		factorMethods:      prev.FactorMethods,
		hasPasskey:         prev.HasPasskey,
		hasGroupRoles:      prev.HasGroupRoles,
	})
	if err != nil {
		return "", authflow.IssuedSession{}, err
	}
	return prev.UserID, authflow.IssuedSession{SessionID: prev.ID, AccessToken: accessToken, AccessExpiresAt: exp, RefreshToken: successor}, nil
}

// graceSuccessorFor decides whether a demoted token is inside its rotation grace
// window and, if so, recovers the successor it rotated into. Every gate must hold:
// the window is enabled, the row carries a seal from a rotation that recorded one,
// the rotation is recent, the session has not expired, and — the load-bearing
// check — the unsealed value hashes to the row's CURRENT token hash. That last one
// makes the whole thing self-verifying: a seal that does not open to the live
// successor is not accepted on the strength of the timestamp alone.
func (s *Engine) graceSuccessorFor(presented string, prev db.SessionByHistoricalTokenHashRow) (string, bool) {
	window := config.RefreshRotationGrace
	if window <= 0 || len(prev.PreviousSuccessorSealed) == 0 || prev.PreviousRotatedAt == nil {
		return "", false
	}
	now := s.nowTime()
	if now.Sub(*prev.PreviousRotatedAt) > window {
		return "", false
	}
	if prev.ExpiresAt != nil && !prev.ExpiresAt.After(now) {
		return "", false
	}
	successor := openGraceSuccessor(presented, prev.PreviousSuccessorSealed)
	if !hmac.Equal(s.hashRefresh(successor), prev.CurrentTokenHash) {
		return "", false
	}
	return successor, true
}

type refreshSessionSnapshot struct {
	sessionID          string
	userID             string
	tenantID           string
	authMethods        []string
	dpopJkt            *string
	freshSince         time.Time
	mfaAuthenticatedAt *time.Time
	deletedAt          *time.Time
	banned             bool
	bannedUntil        *time.Time
	mfaRequired        bool
	hasMfaSettings     bool
	factorMethods      []string
	hasPasskey         bool
	hasGroupRoles      bool
}

// issueSessionAccessToken runs the identity gates for an EXISTING session and mints
// its access token, with the session id riding as the "sid" claim. Both refresh
// paths — normal rotation and grace re-delivery — go through here, so they cannot
// drift apart on who is allowed to hold a token.
//
// All user access, MFA enrollment, and session freshness fields are loaded by
// SessionByCurrentTokenHash / SessionByHistoricalTokenHash, so regular users
// (no group roles) mint with 0 additional DB queries and group members need at
// most 1 UserGroupRoles read for both MFA policy and display root_role.
func (s *Engine) issueSessionAccessToken(ctx context.Context, snap refreshSessionSnapshot) (string, time.Time, error) {
	u := &db.User{
		ID:          snap.userID,
		TenantID:    snap.tenantID,
		DeletedAt:   snap.deletedAt,
		Banned:      snap.banned,
		BannedUntil: snap.bannedUntil,
	}
	if err := s.ensureUserAccess(ctx, u); err != nil {
		return "", time.Time{}, err
	}
	mfaEnabled := snap.hasMfaSettings && len(snap.factorMethods) > 0
	mfa := authflow.MFAStatus{
		Enabled:        mfaEnabled,
		Satisfied:      mfaEnabled,
		AllowedMethods: s.TwoFactorMethods(),
	}

	rootID, _ := s.rootGroupID.Load().(string)
	passkeyProof := hasAuthMethod(snap.authMethods, "swk") && hasAuthMethod(snap.authMethods, "mfa")
	needMFARoleCheck := s.TwoFactorEnabled() && !passkeyProof && !s.requireMFAEnrollment() && !snap.mfaRequired && len(s.mfaRequiredRoles()) > 0
	needRootRole := rootID != ""
	var holdsMFARole bool
	var rootRole string
	if snap.hasGroupRoles && (needMFARoleCheck || needRootRole) {
		assignments, err := s.q.UserGroupRoles(ctx, snap.userID)
		if err != nil {
			if needMFARoleCheck {
				return "", time.Time{}, err
			}
		} else {
			for _, a := range assignments {
				if needMFARoleCheck && !holdsMFARole && s.assignedRoleRequiresMFA(ident.Persona(a.Persona), ident.RoleText(a.Role), a.CustomPermissions) {
					holdsMFARole = true
				}
				if needRootRole && a.PermissionGroupID == rootID {
					role := ident.RoleText(a.Role)
					if _, ok := s.groupSchemaOrDefault().AssignedRole(iam.RootPersona(), role, a.CustomPermissions); ok {
						rootRole = role.String()
					}
				}
			}
		}
	}

	if err := s.requireRefreshSessionMFA(snap, mfa, passkeyProof, holdsMFARole); err != nil {
		if errors.Is(err, iam.ErrTwoFAEnrollmentRequired) || errors.Is(err, errTwoFARequired) {
			return "", time.Time{}, &authflow.MFAContinuationRequiredError{UserID: snap.userID, SessionID: snap.sessionID, Reason: err}
		}
		return "", time.Time{}, err
	}

	authTime, amr, acr := sessionFreshness(snap.freshSince, snap.authMethods, snap.mfaAuthenticatedAt).AssuranceClaims(mfa.Satisfied)
	extra := map[string]any{"sid": snap.sessionID}
	if snap.dpopJkt != nil && *snap.dpopJkt != "" {
		extra["cnf"] = map[string]any{jose.JWKThumbprintMember: *snap.dpopJkt}
	}
	return s.mintAccessTokenForUserWithAssurance(ctx, s.q, u, &mfa, extra, config.AccessTokenTTL, &accessTokenAssurance{
		AuthTime:    authTime,
		AMR:         amr,
		ACR:         acr,
		HasRootRole: true,
		RootRole:    rootRole,
	})
}

func (s *Engine) requireRefreshSessionMFA(snap refreshSessionSnapshot, status authflow.MFAStatus, passkeyProof, holdsMFARole bool) error {
	if !s.TwoFactorEnabled() || passkeyProof {
		return nil
	}
	if s.requireMFAEnrollment() || snap.mfaRequired || holdsMFARole {
		enrolled := false
		for _, method := range snap.factorMethods {
			if strongFactorMethod(method) && s.twoFactorMethodConfigured(iam.TwoFactorMethod(method)) {
				enrolled = true
				break
			}
		}
		if !enrolled && s.PasskeysEnabled() {
			enrolled = snap.hasPasskey
		}
		if !enrolled {
			return iam.ErrTwoFAEnrollmentRequired
		}
		if !policyMFAProof(snap.authMethods) {
			return errTwoFARequired
		}
		return nil
	}
	if !status.Enabled {
		return nil
	}
	if !status.Satisfied {
		return iam.ErrTwoFAEnrollmentRequired
	}
	if !hasAuthMethod(snap.authMethods, "mfa") {
		return errTwoFARequired
	}
	return nil
}

// graceSealDomain separates the seal keystream from hashRefresh's bare SHA-256 of
// the same token, so the hash the database stores can never double as the key that
// opens the seal.
const graceSealDomain = "authkit:refresh-rotation-grace:v1"

// sealGraceSuccessor wraps a freshly minted successor under a keystream derived
// from the token it replaces.
//
// The point of the construction is WHO can open it. The predecessor is 256 bits of
// randomness the database never stores — only its SHA-256 — so a dump of
// refresh_sessions yields the seal and a hash and unseals nothing; at-rest hashing
// is exactly as strong as it was before this column existed. The only party who can
// open the seal is one already presenting the predecessor, which is already the
// credential the successor continues. Re-delivery therefore grants no capability
// the presented token did not already carry, and the seal is one-time by
// construction: each predecessor is used as a key exactly once.
func sealGraceSuccessor(predecessor, successor string) []byte {
	ks := graceKeystream(predecessor, len(successor))
	out := make([]byte, len(successor))
	for i := range out {
		out[i] = successor[i] ^ ks[i]
	}
	return out
}

func openGraceSuccessor(predecessor string, sealed []byte) string {
	ks := graceKeystream(predecessor, len(sealed))
	out := make([]byte, len(sealed))
	for i := range out {
		out[i] = sealed[i] ^ ks[i]
	}
	return string(out)
}

func graceKeystream(predecessor string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for block := byte(0); len(out) < n; block++ {
		m := hmac.New(sha256.New, []byte(predecessor))
		m.Write([]byte(graceSealDomain))
		m.Write([]byte{block})
		out = m.Sum(out)
	}
	return out[:n]
}

func (s *Engine) issueLoginSessionTx(ctx context.Context, q *db.Queries, user *db.User, mfa authflow.MFAStatus, in loginSessionInput) (authflow.IssuedSession, *time.Time, []string, error) {
	now := time.Now().UTC()
	if err := q.UserSetLastLogin(ctx, db.UserSetLastLoginParams{ID: user.ID, LastLogin: now}); err != nil {
		return authflow.IssuedSession{}, nil, nil, err
	}
	sid, rt, exp, evicted, err := s.insertRefreshSessionTx(ctx, q, user.ID, in.UserAgent, net.ParseIP(in.IP), in.AuthMethods)
	if err != nil {
		return authflow.IssuedSession{}, nil, nil, err
	}
	fresh, err := q.SessionFreshSince(ctx, db.SessionFreshSinceParams{UserID: user.ID, SessionID: sid, Issuer: s.cfg.Issuer})
	if err != nil {
		return authflow.IssuedSession{}, nil, nil, err
	}
	authTime, amr, acr := sessionFreshness(fresh.FreshSince, fresh.AuthMethods, fresh.MfaAuthenticatedAt).AssuranceClaims(mfa.Satisfied)
	extra := make(map[string]any, len(in.Extra)+1)
	for k, v := range in.Extra {
		extra[k] = v
	}
	extra["sid"] = sid
	if jkt := authflow.DPoPKey(ctx); jkt != "" {
		extra["cnf"] = map[string]any{jose.JWKThumbprintMember: jkt}
	}
	if policyMFAProof(amr) {
		mfa.Satisfied = true
	}
	token, accessExp, err := s.mintAccessTokenForUserWithAssurance(ctx, q, user, &mfa, extra, config.AccessTokenTTL, &accessTokenAssurance{AuthTime: authTime, AMR: amr, ACR: acr})
	return authflow.IssuedSession{SessionID: sid, RefreshToken: rt, AccessToken: token, AccessExpiresAt: accessExp}, exp, evicted, err
}

// lockLoginAccount serializes proof completion with credential recovery. Zero
// expectedVersion is reserved for trusted host issuance, never an in-flight proof.
func (s *Engine) lockLoginAccount(ctx context.Context, q *db.Queries, userID string, expectedVersion int64) (*db.User, error) {
	return s.lockAuthenticationAccount(ctx, q, userID, expectedVersion, false)
}

// Only verified first-factor completion may consider a deleted account. Normal
// session issuance and refresh retain the strict gate above.
func (s *Engine) lockAuthenticationAccount(ctx context.Context, q *db.Queries, userID string, expectedVersion int64, allowDeleted bool) (*db.User, error) {
	account, err := q.UserCredentialVersionForUpdate(ctx, userID)
	if err != nil {
		return nil, err
	}

	if (!allowDeleted && account.DeletedAt != nil) || banInForce(account.Banned, account.BannedUntil, time.Now()) {
		return nil, errmodel.ErrUserBanned
	}
	if expectedVersion > 0 && account.CredentialVersion != expectedVersion {
		return nil, authflow.ErrProofUnverifiable
	}
	row, err := q.TenantUserByID(ctx, db.TenantUserByIDParams{TenantID: s.tenantKey(ctx), ID: userID})
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// Logout via refresh token was removed; use DELETE /auth/logout with sid claim instead.

func (s *Engine) SessionFreshness(ctx context.Context, userID, sessionID string, now time.Time) (authflow.SessionFreshness, error) {
	if s.pg == nil {
		return authflow.SessionFreshness{}, errors.New("postgres not configured")
	}
	userID = strings.TrimSpace(userID)
	sessionID = strings.TrimSpace(sessionID)
	if userID == "" || sessionID == "" {
		return authflow.SessionFreshness{}, authflow.ErrProofMismatch
	}
	if now.IsZero() {
		now = time.Now()
	}

	fresh, err := s.q.SessionFreshSince(ctx, db.SessionFreshSinceParams{SessionID: sessionID, UserID: userID, Issuer: s.cfg.Issuer})
	if err != nil {
		return authflow.SessionFreshness{}, err
	}

	remaining := authflow.SensitiveActionFreshAuthWindow - now.Sub(fresh.FreshSince)
	if remaining < 0 {
		remaining = 0
	}
	out := sessionFreshness(fresh.FreshSince, fresh.AuthMethods, fresh.MfaAuthenticatedAt)
	out.TimeUntilStepUpRequired, out.StepUpRequiredForSensitiveOps = remaining, remaining <= 0
	if fresh.DpopJkt != nil {
		out.DPoPKey = *fresh.DpopJkt
	}
	return out, nil
}

// CheckSession is the session check (#412) for verified claims: the refresh
// session or device key the token was minted from is still active and its
// account usable. A user's token names one; so does this issuer's jwt-bearer
// resource token, the device key that signed its capability (#437). A token
// that names none, such as one the host minted, is refused too, since
// nothing proves it still stands, but a host's group-bound mint, which
// stands while its user is usable and its group live. Every refusal is ErrSessionRevoked; any
// other credential (an API key, a 2FA-enrollment token, another resource
// token) is forbidden. Permission checks run the same query through the
// identity's session binding.
func (s *Engine) CheckSession(ctx context.Context, cl verify.Claims) error {
	return s.checkSession(ctx, cl, reqmemo.From(ctx))
}

func (s *Engine) checkSession(ctx context.Context, cl verify.Claims, memo *reqmemo.Memo) error {
	if !cl.ValidUntil.IsZero() && time.Now().After(cl.ValidUntil) {
		return iam.ErrTokenExpired
	}
	userID, ok := s.signedInUser(cl)
	if !ok {
		return errmodel.E(errmodel.CodeForbidden)
	}
	if err := s.requirePG(); err != nil {
		return err
	}
	ref := iam.SessionRef{SessionID: cl.SessionID, DeviceKeyID: cl.DeviceKeyID}
	if ref.IsZero() {
		if cl.Group == nil {
			if err := sessionTenant(s.credentialTenant(ctx, s.q, userID, cl.TenantID)); err != nil {
				return err
			}
			return iam.ErrSessionRevoked
		}
		check, hit := memo.Session(userID, "", "")
		if !hit {
			var err error
			check, err = accountLiveCheck(ctx, s.pg, userID, iam.SessionRef{})
			if err != nil {
				return err
			}
			memo.SetSession(check)
		}
		if err := sessionTenant(s.ownedTenant(check.TenantID, cl.TenantID)); err != nil {
			return err
		}
		if !check.Usable {
			return iam.ErrSessionRevoked
		}
		g, err := s.groupStore().groupByID(ctx, cl.Group.GroupID)
		switch {
		case errors.Is(err, iam.ErrGroupNotFound):
			return iam.ErrSessionRevoked
		case err != nil:
			return err
		case g.DeletedAt != nil:
			return iam.ErrSessionRevoked
		}
		return nil
	}
	check, hit := memo.Session(userID, ref.SessionID, ref.DeviceKeyID)
	if !hit {
		var err error
		check, err = accountLiveCheck(ctx, s.pg, userID, ref)
		if err != nil {
			return err
		}
		memo.SetSession(check)
	}
	if err := sessionTenant(s.ownedTenant(check.TenantID, cl.TenantID)); err != nil {
		return err
	}
	if !check.Usable || !check.SignedIn {
		return iam.ErrSessionRevoked
	}
	s.markActive(ctx, check.TenantID, userID)
	return nil
}

// sessionTenant is CheckSession's reading of a tenant check: another
// tenant's account, or none, is a revoked session.
func sessionTenant(_ iam.TenantID, err error) error {
	if errors.Is(err, iam.ErrTenantMismatch) || errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrSessionRevoked
	}
	return err
}

// signedInUser is the account whose sign-in cl stands on: a user's own
// token, or this issuer's resource token standing on a device key.
func (s *Engine) signedInUser(cl verify.Claims) (string, bool) {
	switch {
	case cl.TwoFAEnrollment:
		return "", false
	case cl.IsUser():
		return cl.UserID, true
	case cl.Kind == verify.TokenUser && cl.IsResourceToken() && cl.DeviceKeyID != "" && cl.SessionID == "" && cl.Issuer == s.cfg.Issuer:
		return cl.Subject, isUUID(cl.Subject)
	}
	return "", false
}

// CheckRecentSignIn is the sensitive-action gate, for AuthKit's own
// credential routes and verify.Sensitive alike: CheckSession, then a sign-in
// of the user's own token within authflow.SensitiveActionFreshAuthWindow,
// with a second factor when the account has one (checked live, so a token
// minted before enrollment cannot hide it). A stale sign-in is
// StepUpRequired; any other credential is forbidden.
func (s *Engine) CheckRecentSignIn(ctx context.Context, cl verify.Claims) error {
	if err := s.CheckSession(ctx, cl); err != nil {
		return err
	}
	if !cl.IsUser() || cl.Group != nil && cl.SessionID == "" && cl.DeviceKeyID == "" {
		return errmodel.E(errmodel.CodeForbidden) // a group-bound mint: no sign-in of its own
	}
	mfa := cl.MFAEnrolled
	if !mfa {
		enrolled, err := s.HasUsableMFA(ctx, cl.UserID)
		mfa = enrolled || err != nil // an unknown MFA state counts as enrolled
	}
	if authflow.RecentSignIn(cl.AuthTime, cl.AMR, mfa, s.nowTime()) {
		return nil
	}
	return s.StepUpRequired(ctx, cl.UserID)
}

// StepUpRequired is the step_up_required error for userID, carrying how the
// account can step up: its methods, the window, and its second factors.
func (s *Engine) StepUpRequired(ctx context.Context, userID string) error {
	settings, _ := s.Get2FASettings(ctx, userID)
	if required, err := s.userRequiresMFA(ctx, s.pg, userID); err != nil {
		return err
	} else if required {
		settings = policyFactorSettings(settings)
	}
	methods, err := s.stepUpMethods(ctx, userID, settings)
	if err != nil {
		return errmodel.Internal("step_up_methods", err)
	}
	return errmodel.E(errmodel.CodeStepUpRequired, errmodel.WithDetails(authflow.StepUpRequired{
		StepUpMethods: methods,
		MaxAgeSeconds: int64(authflow.SensitiveActionFreshAuthWindow.Seconds()),
		Factors:       authflow.StepUpFactors(settings),
	}))
}

// providerSupportsStepUp reports whether the configured provider name can
// re-authenticate a signed-in user.
func (s *Engine) providerSupportsStepUp(name string) bool {
	for _, p := range s.providers {
		if p != nil && strings.EqualFold(p.Name(), strings.TrimSpace(name)) {
			return p.SupportsStepUp()
		}
	}
	return false
}

func sessionFreshness(since time.Time, methods []string, mfaAt *time.Time) authflow.SessionFreshness {
	out := authflow.SessionFreshness{LastAuthenticatedAt: since, AuthMethods: authflow.NormalizeAuthMethods(methods)}
	if mfaAt != nil {
		out.MFAAuthenticatedAt = *mfaAt
	}
	return out
}

func (s *Engine) MarkSessionAuthenticated(ctx context.Context, userID, sessionID string) error {
	return s.MarkSessionAuthenticatedWithMethods(ctx, userID, sessionID, []string{"pwd"})
}

// MarkSessionAuthenticatedWithMethods refreshes the session's sensitive-action
// auth window and records how the user re-proved identity.
func (s *Engine) MarkSessionAuthenticatedWithMethods(ctx context.Context, userID, sessionID string, authMethods []string) error {
	if s.pg == nil {
		return errors.New("postgres not configured")
	}
	userID = strings.TrimSpace(userID)
	sessionID = strings.TrimSpace(sessionID)
	if userID == "" || sessionID == "" {
		return authflow.ErrProofMismatch
	}
	n, err := s.q.SessionMarkAuthenticated(ctx, db.SessionMarkAuthenticatedParams{
		SessionID:   sessionID,
		UserID:      userID,
		Issuer:      s.cfg.Issuer,
		AuthMethods: authflow.NormalizeAuthMethods(authMethods),
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return authflow.ErrProofMismatch
	}
	return nil
}

// RevokeSessionByIDForUser revokes a session by id ensuring it belongs to the
// user; an unknown or revoked session is left as it is.
func (s *Engine) RevokeSessionByIDForUser(ctx context.Context, userID, sessionID string) error {
	if s.pg == nil || !isUUID(sessionID) {
		return nil
	}
	reason := authflow.SessionRevokeReasonFrom(ctx)
	if reason == nil {
		v := string(authflow.SessionRevokeReasonUserRevoke)
		reason = &v
	}
	sid, err := s.q.SessionRevokeByIDForUser(ctx, db.SessionRevokeByIDForUserParams{ID: sessionID, UserID: userID, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	s.logSessionRevoked(ctx, userID, sid, reason)
	return nil
}

// RevokeIssuerSessions revokes the user's refresh sessions on this issuer only,
// optionally keeping one: a user's own "sign out my other sessions" here.
func (s *Engine) RevokeIssuerSessions(ctx context.Context, userID string, keepSessionID *string) error {
	if s.pg == nil {
		return nil
	}
	reason := authflow.SessionRevokeReasonFrom(ctx)
	if reason == nil {
		v := string(authflow.SessionRevokeReasonUserRevokeAll)
		reason = &v
	}
	tx, err := s.beginAuthorityTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	q := s.qtx(tx)
	if _, err := q.UserCredentialVersionForUpdate(ctx, userID); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	revoked, err := revokeSessionsTx(ctx, q, userID, []string{s.cfg.Issuer}, keepSessionID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.logRevokedSessions(ctx, userID, revoked, *reason)
	return nil
}

// accountIssuers is the normalized account-level revocation scope (a copy).
func (s *Engine) accountIssuers() []string {
	if len(s.cfg.AccountIssuers) == 0 {
		return []string{s.cfg.Issuer}
	}
	return slices.Clone(s.cfg.AccountIssuers)
}

// revokedSession identifies a revoked session for post-commit audit.
type revokedSession struct{ ID, Issuer string }

// revokeSessionsTx is the one bulk revocation. issuers is the scope: this
// issuer for session-level actions, accountIssuers() for account-level ones.
func revokeSessionsTx(ctx context.Context, q *db.Queries, userID string, issuers []string, keepSessionID *string) ([]revokedSession, error) {
	if keepSessionID != nil && *keepSessionID == "" {
		keepSessionID = nil
	}
	rows, err := q.SessionsRevokeAll(ctx, db.SessionsRevokeAllParams{UserID: userID, Issuers: issuers, KeepSessionID: keepSessionID})
	if err != nil {
		return nil, err
	}
	out := make([]revokedSession, len(rows))
	for i, r := range rows {
		out[i] = revokedSession{ID: r.ID, Issuer: r.Issuer}
	}
	return out, nil
}

// logRevokedSessions records each revocation under the session's own issuer.
func (s *Engine) logRevokedSessions(ctx context.Context, userID string, revoked []revokedSession, reason string) {
	for _, r := range revoked {
		s.logSessionEvent(ctx, authflow.AuthSessionEvent{Issuer: r.Issuer, UserID: userID, SessionID: r.ID, Event: iam.SessionEventRevoked, Reason: &reason})
	}
}

// enforceSessionLimitTx evicts the oldest sessions so that inserting one more keeps
// the user at or below SessionMaxPerUser. It runs on the caller's transaction-bound
// queries (q) — under the per-user advisory lock taken by the caller — so the count +
// evict + the subsequent insert observe a consistent view and the active count can
// never exceed the cap. Returns the evicted session ids for the caller to audit after
// commit (so a logging failure can't roll back the eviction).
func (s *Engine) enforceSessionLimitTx(ctx context.Context, q *db.Queries, userID, issuer string) ([]string, error) {
	if config.Tuned(s.cfg).SessionMaxPerUser <= 0 {
		return nil, nil
	}
	count, err := q.SessionsCountActive(ctx, db.SessionsCountActiveParams{UserID: userID, Issuer: issuer})
	if err != nil {
		return nil, err
	}
	if int(count) < config.Tuned(s.cfg).SessionMaxPerUser {
		return nil, nil
	}
	// evict-oldest in a single statement so inserting one more lands at the cap
	excess := int(count) - config.Tuned(s.cfg).SessionMaxPerUser + 1
	if excess <= 0 {
		return nil, nil
	}
	ids, err := q.SessionsEvictOldest(ctx, db.SessionsEvictOldestParams{UserID: userID, Issuer: issuer, EvictCount: int64(excess)})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Engine) revokeReusedSession(ctx context.Context, sessionID, userID string) error {
	_, err := s.q.SessionRevokeByIDForUser(ctx, db.SessionRevokeByIDForUserParams{ID: sessionID, UserID: userID, Issuer: s.cfg.Issuer})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // already revoked
	}
	if err != nil {
		return err
	}
	reason := string(authflow.SessionRevokeReasonRefreshReuseDetected)
	s.logSessionRevoked(ctx, userID, sessionID, &reason)
	return nil
}

// revokeReusedSessionEnsured revokes a session on refresh-token-reuse
// detection, retrying once before logging a CRITICAL, page-able security event.
// The revoke IS the refresh-token-theft defense (it ends the session a reused
// refresh token belongs to), so a silently-swallowed failure would leave the
// attacker's stolen-but-rotated token valid. The reuse attempt itself is always
// rejected by the caller; this only ensures the session dies too.
func (s *Engine) revokeReusedSessionEnsured(ctx context.Context, sessionID, userID string) {
	if err := s.revokeReusedSession(ctx, sessionID, userID); err == nil {
		return
	} else {
		s.log.ErrorContext(ctx, "authkit: revoking a session after refresh-token reuse failed; retrying", "session_id", sessionID, "user_id", userID, "error", err)
	}
	if err := s.revokeReusedSession(ctx, sessionID, userID); err != nil {
		s.log.ErrorContext(ctx, "authkit: CRITICAL: revoking a session after refresh-token reuse failed again; stolen refresh tokens may remain valid, investigate immediately", "session_id", sessionID, "user_id", userID, "error", err)
	}
}

func (s *Engine) hashRefresh(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

func nullable(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}

// ipText renders an IP for an inet column parameter (nil -> NULL).
func ipText(ip net.IP) *string {
	if ip == nil {
		return nil
	}
	v := ip.String()
	return &v
}

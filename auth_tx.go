package authkit

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/ops"
)

// TxClient runs AuthKit operations inside a host-owned PostgreSQL transaction
// so AuthKit's changes commit or roll back atomically with the host's: a group
// and the app row that stores its ID, or neither.
//
// tx must be a READ COMMITTED transaction on the database of Deps.Postgres;
// AuthKit's schema needs no search_path entry. AuthKit works in a savepoint of
// tx: a refused operation rolls back to it and leaves tx usable. Its authority
// lock, credential sweep and event records are all part of tx, and the lock is
// held until tx ends, so commit promptly.
//
// TxClient exposes only the operations that support joining a host transaction.
type TxClient struct {
	scope *clientScope
	tx    pgx.Tx
}

// InTx returns a TxClient bound to tx on this Client's tenant scope.
func (a *Client) InTx(tx pgx.Tx) *TxClient {
	if a == nil {
		return &TxClient{tx: tx}
	}
	return &TxClient{scope: &a.scope, tx: tx}
}

// InTx returns a TxClient bound to tx on this TenantClient's tenant scope.
func (t *TenantClient) InTx(tx pgx.Tx) *TxClient {
	if t == nil {
		return &TxClient{tx: tx}
	}
	return &TxClient{scope: &t.scope, tx: tx}
}

func (t *TxClient) requireTx() (ops.Option, error) {
	if t == nil || t.scope == nil || t.scope.engine == nil || t.tx == nil {
		return ops.Option{}, errors.New("authkit: InTx requires a non-nil pgx.Tx")
	}
	return ops.InTx(t.tx), nil
}

// CreateGroup creates a group of a declared persona inside the host transaction.
func (t *TxClient) CreateGroup(ctx context.Context, g iam.NewGroup) (iam.Group, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.Group{}, err
	}
	return t.scope.engine.CreateGroup(t.scope.operationContext(ctx), g, opt)
}

// DeleteGroup soft-deletes a group inside the host transaction.
func (t *TxClient) DeleteGroup(ctx context.Context, ref iam.GroupRef) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.DeleteGroup(t.scope.groupContext(ctx), ref, opt)
}

// PurgeGroup permanently deletes a group inside the host transaction.
func (t *TxClient) PurgeGroup(ctx context.Context, ref iam.GroupRef) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.PurgeGroup(t.scope.groupContext(ctx), ref, opt)
}

// SetGroupRole assigns role to subject in ref inside the host transaction.
func (t *TxClient) SetGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role) (iam.GroupMember, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.GroupMember{}, err
	}
	return t.scope.engine.SetGroupRole(t.scope.groupContext(ctx), who, ref, subject, role, opt)
}

// RemoveGroupMember removes subject's role in ref inside the host transaction.
func (t *TxClient) RemoveGroupMember(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.RemoveGroupMember(t.scope.groupContext(ctx), who, ref, subject, opt)
}

// RemoveGroupMemberIfRole removes subject from ref only while it holds role,
// inside the host transaction.
func (t *TxClient) RemoveGroupMemberIfRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.RemoveGroupMember(t.scope.groupContext(ctx), who, ref, subject, opt, ops.IfRole(role))
}

// EnsureUserRole ensures the account u holds role in group inside the host
// transaction.
func (t *TxClient) EnsureUserRole(ctx context.Context, group iam.GroupRef, u iam.UserRef, role iam.Role) (iam.User, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.User{}, err
	}
	return t.scope.engine.EnsureUserRole(t.scope.operationContext(ctx), group, u, role, opt)
}

// ListGroupMembers lists a group's members inside the host transaction,
// observing uncommitted membership and WithUsers writes on the same connection.
func (t *TxClient) ListGroupMembers(ctx context.Context, ref iam.GroupRef, q iam.MemberQuery) (iam.ListPage[iam.GroupMember], error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.ListPage[iam.GroupMember]{}, err
	}
	return t.scope.engine.ListGroupMembers(t.scope.groupContext(ctx), ref, q, opt)
}

// CreateGroupRole defines a custom role in ref inside the host transaction.
func (t *TxClient) CreateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, r iam.NewGroupRole) (iam.GroupRole, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.GroupRole{}, err
	}
	return t.scope.engine.CreateGroupRole(t.scope.groupContext(ctx), who, ref, r, opt)
}

// UpdateGroupRole replaces a custom role's grants inside the host transaction.
func (t *TxClient) UpdateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, u iam.GroupRoleUpdate) (iam.GroupRole, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.GroupRole{}, err
	}
	return t.scope.engine.UpdateGroupRole(t.scope.groupContext(ctx), who, ref, role, u, opt)
}

// DeleteGroupRole deletes a custom role inside the host transaction.
func (t *TxClient) DeleteGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.DeleteGroupRole(t.scope.groupContext(ctx), who, ref, role, opt)
}

// CreateUser creates a native account inside the host transaction.
func (t *TxClient) CreateUser(ctx context.Context, u iam.NewUser) (iam.User, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.User{}, err
	}
	return t.scope.engine.CreateUser(t.scope.operationContext(ctx), u, opt)
}

// PatchPublicMetadata applies an RFC 7396 JSON Merge Patch to an account's
// public metadata inside the host transaction.
func (t *TxClient) PatchPublicMetadata(ctx context.Context, who auth.Identity, userID string, patch map[string]any) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.PatchPublicMetadata(t.scope.operationContext(ctx), who, userID, patch, opt)
}

// Unban lifts a ban on an account inside the host transaction.
func (t *TxClient) Unban(ctx context.Context, who auth.Identity, userID string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.Unban(t.scope.operationContext(ctx), who, userID, opt)
}

// CreateAPIKey issues a group API key inside the host transaction.
func (t *TxClient) CreateAPIKey(ctx context.Context, who auth.Identity, ref iam.GroupRef, k iam.NewAPIKey) (iam.APIKeyCreated, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.APIKeyCreated{}, err
	}
	return t.scope.engine.CreateAPIKey(t.scope.groupContext(ctx), who, ref, k, opt)
}

// RevokeAPIKey revokes a group API key inside the host transaction.
func (t *TxClient) RevokeAPIKey(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.RevokeAPIKey(t.scope.groupContext(ctx), who, ref, id, opt)
}

// CreateInvitation creates a link invitation inside the host transaction.
// Email invitations are refused inside a transaction because email is sent
// immediately.
func (t *TxClient) CreateInvitation(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewInvitation) (iam.InvitationCreated, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.InvitationCreated{}, err
	}
	return t.scope.engine.CreateInvitation(t.scope.groupContext(ctx), who, ref, n, opt)
}

// RevokeInvitation revokes a group invitation inside the host transaction.
func (t *TxClient) RevokeInvitation(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.RevokeInvitation(t.scope.groupContext(ctx), who, ref, id, opt)
}

// CreateGroupOAuthClient registers a group OAuth client inside the host
// transaction.
func (t *TxClient) CreateGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewOAuthClient) (iam.OAuthClientCreated, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.OAuthClientCreated{}, err
	}
	return t.scope.engine.CreateGroupOAuthClient(t.scope.groupContext(ctx), who, ref, n, opt)
}

// UpdateGroupOAuthClient updates a group OAuth client inside the host
// transaction.
func (t *TxClient) UpdateGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string, u iam.OAuthClientUpdate) (iam.OAuthClient, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.OAuthClient{}, err
	}
	return t.scope.engine.UpdateGroupOAuthClient(t.scope.groupContext(ctx), who, ref, clientID, u, opt)
}

// RotateGroupOAuthClientSecret rotates a group OAuth client's secret inside the
// host transaction.
func (t *TxClient) RotateGroupOAuthClientSecret(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string) (string, error) {
	opt, err := t.requireTx()
	if err != nil {
		return "", err
	}
	return t.scope.engine.RotateGroupOAuthClientSecret(t.scope.groupContext(ctx), who, ref, clientID, opt)
}

// DeleteGroupOAuthClient deletes a group OAuth client inside the host
// transaction.
func (t *TxClient) DeleteGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.DeleteGroupOAuthClient(t.scope.groupContext(ctx), who, ref, clientID, opt)
}

// UpsertRemoteApplication registers or updates a group's remote application
// inside the host transaction.
func (t *TxClient) UpsertRemoteApplication(ctx context.Context, who auth.Identity, ref iam.GroupRef, app iam.RemoteApplication) (iam.RemoteApplication, error) {
	opt, err := t.requireTx()
	if err != nil {
		return iam.RemoteApplication{}, err
	}
	return t.scope.engine.UpsertRemoteApplication(t.scope.groupContext(ctx), who, ref, app, opt)
}

// DeleteRemoteApplication deletes a group's remote application inside the host
// transaction.
func (t *TxClient) DeleteRemoteApplication(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.DeleteRemoteApplication(t.scope.groupContext(ctx), who, ref, id, opt)
}

// DeclareRemoteApplications declares a group's remote applications inside the
// host transaction.
func (t *TxClient) DeclareRemoteApplications(ctx context.Context, ref iam.GroupRef, apps []iam.RemoteApplication) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.DeclareRemoteApplications(t.scope.groupContext(ctx), ref, apps, opt)
}

// RemoveRemoteUserRole removes a trusted issuer user's role in ref inside the
// host transaction.
func (t *TxClient) RemoveRemoteUserRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, remoteUserID string) error {
	opt, err := t.requireTx()
	if err != nil {
		return err
	}
	return t.scope.engine.RemoveRemoteUserRole(t.scope.groupContext(ctx), who, ref, remoteUserID, opt)
}

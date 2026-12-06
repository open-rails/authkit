// Package ops declares AuthKit's operations once, with the signatures of the
// root Client's methods. The engine implements Operations; the Client and the
// HTTP layer drive it through this interface, and a remote Client would be a
// second implementation.
package ops

import (
	"context"

	"github.com/open-rails/authkit/auth"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/verify"
)

// Operations is every operation of the Client that a remote deployment could
// serve: everything but the embedding-only methods (New, Start, Close,
// Handler, Routes, Mount, verifiers, River).
type Operations interface {
	ListEvents(ctx context.Context, q iam.EventQuery) (iam.EventPage, error)
	// Accounts.
	User(ctx context.Context, ref iam.UserRef, opts ...Option) (iam.User, error)
	Users(ctx context.Context, ids []string) (map[string]iam.User, error)
	PublicUsers(ctx context.Context, ids []string) (map[string]iam.PublicUser, error)
	ListUsers(ctx context.Context, q iam.UserQuery) (iam.ListPage[iam.UserEntry], error)
	UserMetrics(ctx context.Context, q iam.UserMetricsQuery) (iam.UserMetrics, error)
	UserAgreements(ctx context.Context, userID string) ([]iam.AgreementAcceptance, error)
	AgreementsDue(ctx context.Context, userID string) ([]iam.Agreement, error)
	AcceptAgreements(ctx context.Context, userID string, refs []iam.AgreementRef, opts ...Option) error
	OAuthConsents(ctx context.Context, userID string) ([]iam.OAuthConsent, error)
	RevokeConsent(ctx context.Context, userID, clientID string, opts ...Option) error

	// Group OAuth clients.
	CreateGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewOAuthClient, opts ...Option) (iam.OAuthClientCreated, error)
	GroupOAuthClients(ctx context.Context, ref iam.GroupRef) ([]iam.OAuthClient, error)
	GroupOAuthClient(ctx context.Context, ref iam.GroupRef, clientID string) (iam.OAuthClient, error)
	UpdateGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string, u iam.OAuthClientUpdate, opts ...Option) (iam.OAuthClient, error)
	RotateGroupOAuthClientSecret(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string, opts ...Option) (string, error)
	DeleteGroupOAuthClient(ctx context.Context, who auth.Identity, ref iam.GroupRef, clientID string, opts ...Option) error
	ResolveUsername(ctx context.Context, name string) (iam.NameResolution, error)
	CheckUsername(ctx context.Context, name string) error
	GenerateUsername(ctx context.Context) (string, error)
	NameReservations(ctx context.Context, q iam.NameReservationQuery) (iam.ListPage[iam.NameReservation], error)
	ReleaseNames(ctx context.Context, who auth.Identity, r iam.NameRelease, opts ...Option) (iam.NameReleaseResult, error)
	DeviceKeys(ctx context.Context, userID string) ([]iam.DeviceKey, error)
	CreateUser(ctx context.Context, u iam.NewUser, opts ...Option) (iam.User, error)
	UpdateUser(ctx context.Context, who auth.Identity, userID string, u iam.UserUpdate, opts ...Option) (iam.User, error)
	PatchPublicMetadata(ctx context.Context, who auth.Identity, userID string, patch map[string]any, opts ...Option) error
	Ban(ctx context.Context, who auth.Identity, userID string, b iam.Ban, opts ...Option) error
	Unban(ctx context.Context, who auth.Identity, userID string, opts ...Option) error
	DeleteUsers(ctx context.Context, who auth.Identity, ids []string, opts ...Option) ([]iam.OpResult, error)
	RestoreUsers(ctx context.Context, who auth.Identity, ids []string, opts ...Option) ([]iam.OpResult, error)
	PurgeUsers(ctx context.Context, ids []string, opts ...Option) ([]iam.OpResult, error)
	ResetAccountMFA(ctx context.Context, userID string, opts ...Option) error

	// Sessions and tokens.
	Sessions(ctx context.Context, userID string) ([]iam.Session, error)
	ListSessionEvents(ctx context.Context, userID string, q iam.SessionEventQuery) (iam.ListPage[iam.SessionEvent], error)
	RevokeSession(ctx context.Context, who auth.Identity, userID, sessionID string, opts ...Option) error
	RevokeAccountSessions(ctx context.Context, who auth.Identity, userID string, opts ...Option) (iam.AccountSessionRevocation, error)
	MintAccessToken(ctx context.Context, userID string, o iam.AccessTokenOptions, opts ...Option) (iam.Token, error)
	CheckSession(ctx context.Context, cl verify.Claims) error
	CheckRecentSignIn(ctx context.Context, cl verify.Claims) error

	// Groups, roles and permissions.
	Group(ctx context.Context, ref iam.GroupRef) (iam.Group, error)
	Groups(ctx context.Context, ids []string) (map[string]iam.Group, error)
	ListGroups(ctx context.Context, q iam.GroupQuery) (iam.ListPage[iam.Group], error)
	ListGroupMembers(ctx context.Context, ref iam.GroupRef, q iam.MemberQuery, opts ...Option) (iam.ListPage[iam.GroupMember], error)
	ListMemberships(ctx context.Context, s iam.Subject, p iam.PageRequest) (iam.ListPage[iam.Membership], error)
	GroupRoles(ctx context.Context, ref iam.GroupRef, subjects []iam.Subject) (map[iam.Subject]iam.Role, error)
	CreateGroup(ctx context.Context, g iam.NewGroup, opts ...Option) (iam.Group, error)
	DeleteGroup(ctx context.Context, ref iam.GroupRef, opts ...Option) error
	PurgeGroup(ctx context.Context, ref iam.GroupRef, opts ...Option) error
	SetGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, role iam.Role, opts ...Option) (iam.GroupMember, error)
	RemoveGroupMember(ctx context.Context, who auth.Identity, ref iam.GroupRef, subject iam.Subject, opts ...Option) error
	Can(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error)
	CanDirect(ctx context.Context, who auth.Identity, ref iam.GroupRef, perm iam.Perm) (bool, error)
	EffectivePermissions(ctx context.Context, who auth.Identity, refs []iam.GroupRef) (map[string][]iam.Perm, error)
	KnownPermission(perm iam.Perm) bool
	Persona(name string) (iam.Persona, error)
	Permission(text string) (iam.Perm, error)
	Role(text string) (iam.Role, error)
	RolePermissions(role iam.Role) ([]iam.Perm, error)

	// Custom roles.
	ListGroupRoles(ctx context.Context, ref iam.GroupRef) ([]iam.GroupRole, error)
	GroupRole(ctx context.Context, ref iam.GroupRef, role iam.Role) (iam.GroupRole, error)
	CreateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, r iam.NewGroupRole, opts ...Option) (iam.GroupRole, error)
	UpdateGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, u iam.GroupRoleUpdate, opts ...Option) (iam.GroupRole, error)
	DeleteGroupRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, role iam.Role, opts ...Option) error

	// API keys.
	CreateAPIKey(ctx context.Context, who auth.Identity, ref iam.GroupRef, k iam.NewAPIKey, opts ...Option) (iam.APIKeyCreated, error)
	ListAPIKeys(ctx context.Context, ref iam.GroupRef, p iam.PageRequest) (iam.ListPage[iam.APIKey], error)
	RevokeAPIKey(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string, opts ...Option) error
	ResolveAPIKey(ctx context.Context, token string) (iam.ResolvedAPIKey, error)
	CreatePersonalAccessToken(ctx context.Context, who auth.Identity, in iam.NewPersonalAccessToken, opts ...Option) (iam.PersonalAccessTokenCreated, error)
	ListPersonalAccessTokens(ctx context.Context, who auth.Identity, page iam.PageRequest) (iam.ListPage[iam.PersonalAccessToken], error)
	RevokePersonalAccessToken(ctx context.Context, who auth.Identity, id string, opts ...Option) error
	ResolvePersonalAccessToken(ctx context.Context, token string) (iam.ResolvedPersonalAccessToken, error)

	// Invitations.
	CreateInvitation(ctx context.Context, who auth.Identity, ref iam.GroupRef, n iam.NewInvitation, opts ...Option) (iam.InvitationCreated, error)
	ListInvitations(ctx context.Context, ref iam.GroupRef, p iam.PageRequest) (iam.ListPage[iam.Invitation], error)
	RevokeInvitation(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string, opts ...Option) error

	// Remote applications: the issuers resource servers trust.
	UpsertRemoteApplication(ctx context.Context, who auth.Identity, ref iam.GroupRef, app iam.RemoteApplication, opts ...Option) (iam.RemoteApplication, error)
	DeleteRemoteApplication(ctx context.Context, who auth.Identity, ref iam.GroupRef, id string, opts ...Option) error
	RemoteApplication(ctx context.Context, ref iam.AppRef) (iam.RemoteApplication, error)
	ListRemoteApplications(ctx context.Context, ref iam.GroupRef, p iam.PageRequest) (iam.ListPage[iam.RemoteApplication], error)
	DeclareRemoteApplications(ctx context.Context, ref iam.GroupRef, apps []iam.RemoteApplication, opts ...Option) error
	RemoteUserRoles(ctx context.Context, ref iam.GroupRef) ([]iam.RemoteUserRole, error)
	RemoveRemoteUserRole(ctx context.Context, who auth.Identity, ref iam.GroupRef, remoteUserID string, opts ...Option) error

	// Bootstrap, import and provider links.
	ApplyBootstrapManifest(ctx context.Context, m iam.BootstrapManifest, o iam.BootstrapOptions, opts ...Option) (iam.BootstrapResult, error)
	EnsureUserRole(ctx context.Context, group iam.GroupRef, u iam.UserRef, role iam.Role, opts ...Option) (iam.User, error)
	ImportUsers(ctx context.Context, rows []iam.ImportUser, o iam.ImportOptions, opts ...Option) (iam.ImportResult, error)
	ImportSessionEvents(ctx context.Context, rows []iam.ImportSessionEvent, opts ...Option) (iam.ImportSessionEventsResult, error)
	ImportSolanaLinks(ctx context.Context, rows []iam.ImportSolanaLink, opts ...Option) (iam.ImportSolanaLinksResult, error)
	LinkProvider(ctx context.Context, userID string, l iam.ProviderLink, opts ...Option) error
	ReconcileProvider(ctx context.Context, userID, expectedSubject string, desired iam.ProviderLink, opts ...Option) error

	// SCIM provisioning.
	ProvisioningTargets(ctx context.Context) ([]iam.ProvisioningTarget, error)
	ProvisionUsers(ctx context.Context, target string, userIDs []string) error
	DeprovisionUsers(ctx context.Context, target string, userIDs []string) error
}

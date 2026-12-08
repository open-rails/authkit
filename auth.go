package authkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/builtwith"
	"github.com/open-rails/authkit/internal/engine"
	"github.com/open-rails/authkit/internal/httpapi"
	"github.com/open-rails/authkit/internal/logx"
	"github.com/open-rails/authkit/internal/testclock"
	"github.com/open-rails/authkit/verify"
	riverhelpers "github.com/open-rails/helpers/river"
	"github.com/riverqueue/river"
)

// clientScope holds the shared engine, HTTP surface, dependencies and optional
// tenant selection shared by Client, TenantClient, domain sub-clients and
// TxClient.
type clientScope struct {
	engine   *engine.Engine
	http     *httpapi.Service
	mount    *httpapi.Mount
	deps     Deps
	tenantID iam.TenantID
}

// Client is AuthKit embedded in a host: the engine and, when Config.HTTP is
// set, its HTTP surface. Build it with New, then Start it. Domain operations
// are grouped on focused sub-clients (Users, Groups, APIKeys, Invitations,
// OAuth, RemoteApps, Sessions, PersonalTokens, Agreements, Events, Imports,
// Provisioning, Tenants), and transactional operations run through InTx(tx).
// ForTenant returns a *TenantClient scoped to a single tenant without
// deployment lifecycle methods.
//
// Client is the authority verify's middleware takes: verify.Required(client),
// verify.RequirePermission(client, perm), verify.RequireTenantMember(client, id).
type Client struct {
	scope clientScope
	// cfg is what New was given (internal/builtwith).
	cfg Config
}

func init() {
	builtwith.Of = func(client any) (Config, Deps, bool) {
		a, ok := client.(*Client)
		if !ok || a == nil {
			return Config{}, Deps{}, false
		}
		return a.cfg, a.scope.deps, true
	}
	testclock.Use = func(client any, now func() time.Time) {
		switch c := client.(type) {
		case *Client:
			c.scope.engine.SetClock(now)
		case *TenantClient:
			c.scope.engine.SetClock(now)
		default:
			panic("authkit: testclock.Use requires *authkit.Client or *authkit.TenantClient")
		}
	}
}

var (
	_ verify.Authority               = (*Client)(nil)
	_ verify.Authority               = (*TenantClient)(nil)
	_ verify.TenantMemberAuthority   = (*Client)(nil)
	_ verify.TenantMemberAuthority   = (*TenantClient)(nil)
	_ verify.CredentialChecker       = (*Client)(nil)
	_ verify.CredentialChecker       = (*TenantClient)(nil)
	_ verify.DirectPermissionChecker = (*Client)(nil)
	_ verify.DirectPermissionChecker = (*TenantClient)(nil)
)

// New builds AuthKit from host configuration and dependencies. It first
// creates or upgrades AuthKit's and River's tables (Config.Database) through
// Deps.Postgres (Deps.PostgresSession when set), whose role owns them, waiting
// up to 30 seconds for PostgreSQL to answer; replicas booting together are
// safe, and a schema a newer build already migrated boots unchanged. ctx
// bounds the boot-time database work. Database.SkipMigrations validates the
// existing migration ledgers instead; use Migrate explicitly before starting
// such an application.
//
// New fails only when AuthKit cannot run safely: PostgreSQL unreachable or
// its migrations failing, no usable signing key, or configuration it cannot
// interpret without risking a weaker posture. A misconfigured or unreachable
// optional dependency (an identity provider, a remote application, a sender,
// Redis) is logged and switches off only what needs it; Probes reports it.
func New(ctx context.Context, cfg Config, deps Deps) (_ *Client, err error) {
	deps.Logger = logx.Or(deps.Logger)
	e, err := engine.New(ctx, cfg, deps)
	if err != nil {
		return nil, err
	}
	a := &Client{
		scope: clientScope{engine: e, deps: deps},
		cfg:   cfg,
	}
	defer func() {
		if err != nil {
			_ = a.Close(context.WithoutCancel(ctx))
		}
	}()
	if e.Config().HTTP != nil {
		if a.scope.http, a.scope.mount, err = newHTTP(e, deps); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// newHTTP builds the HTTP layer and its one mounted handler, serving the
// identity providers the engine kept.
func newHTTP(e *engine.Engine, deps Deps) (*httpapi.Service, *httpapi.Mount, error) {
	deps.Providers = e.Providers()
	svc, err := httpapi.New(e, e.Config(), deps)
	if err != nil {
		return nil, nil, err
	}
	e.SetSendLimiter(svc.Limiter())
	mount, err := httpapi.NewMount(svc)
	if err != nil {
		svc.Close()
		return nil, nil, err
	}
	return svc, mount, nil
}

// StartOption configures Start.
type StartOption func(*startOptions)

type startOptions struct {
	fleet              *river.Client[pgx.Tx]
	hostOwns           bool
	setEntitlements    bool
	entitlements       func(ctx context.Context, userIDs []string) (map[string][]string, error)
	entitlementHolders func(ctx context.Context, entitlement string) ([]string, error)
}

// WithRiverClient runs AuthKit's jobs on the host's River fleet, which
// riverhelpers.New built with RiverJobs in Config.Database.RiverSchema. AuthKit enqueues
// through it and never starts or stops it.
func WithRiverClient(fleet *river.Client[pgx.Tx]) StartOption {
	return func(o *startOptions) { o.fleet, o.hostOwns = fleet, true }
}

// WithEntitlements binds the host's entitlements callbacks at Start instead of
// Deps, for hosts whose billing layer depends on AuthKit being constructed
// first. Either callback may be nil to leave that hook unset.
func WithEntitlements(
	fn func(ctx context.Context, userIDs []string) (map[string][]string, error),
	holders func(ctx context.Context, entitlement string) ([]string, error),
) StartOption {
	return func(o *startOptions) {
		o.setEntitlements = true
		o.entitlements = fn
		o.entitlementHolders = holders
	}
}

// Start starts AuthKit's background work: River (required account cleanup and
// auth-state maintenance) and the senders' health checks. With no options it
// builds and runs AuthKit's own River client in Config.Database.RiverSchema; with
// WithRiverClient the jobs run on the host's fleet. Jobs queued before Start
// wait for it. Call it once, before serving. With iam.RouteSetup mounted and
// no usable account holding a root role, it logs the setup link that creates
// the owner (IssueSetupLink).
func (a *Client) Start(ctx context.Context, opts ...StartOption) error {
	var o startOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.hostOwns && o.fleet == nil {
		return errors.New("authkit: WithRiverClient requires a River client")
	}
	return a.scope.engine.Start(ctx, engine.StartOptions{
		Fleet:              o.fleet,
		SetEntitlements:    o.setEntitlements,
		Entitlements:       o.entitlements,
		EntitlementHolders: o.entitlementHolders,
	})
}

// RiverJobs contributes AuthKit's jobs to the host's River fleet: compose it
// with riverhelpers.New, then pass that fleet to Start with WithRiverClient.
func (a *Client) RiverJobs() riverhelpers.Contribution { return a.scope.engine.RiverJobs() }

// Close stops what Start started and releases AuthKit's own resources; ctx
// bounds stopping its own River client. The host's pool and River fleet stay
// open.
func (a *Client) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.scope.http.Close()
	return a.scope.engine.Close(ctx)
}

// IssueSetupLink issues a single-use link, valid 24 hours, that creates an
// owner account: the host's break-glass, for a command run from its own
// shell, like Vault's generate-root. It replaces the link Start logged, and
// works while administrators exist; Start's own link dies once anyone holds a
// root role. It needs iam.RouteSetup mounted. The link opens
// Config.FrontendURL's /setup page (auth-ui's OwnerSetup).
func (a *Client) IssueSetupLink(ctx context.Context) (iam.SetupLink, error) {
	return a.scope.engine.IssueSetupLink(a.scope.operationContext(ctx))
}

// Logger is what AuthKit logs through: Deps.Logger, or slog.Default() when
// it was nil. verify's gates over the Client log through it.
func (a *Client) Logger() *slog.Logger { return a.scope.logger() }

// EmailAvailable reports whether email flows are offered: Deps.Email is set
// and its health verdict (EmailHealth) is not a failure.
func (a *Client) EmailAvailable() bool { return a.scope.engine.EmailAvailable() }

// EmailHealth is the Deps.Email health verdict and when the check behind it
// started; a zero time means no check has run. Start runs CheckHealth every
// five minutes, and once 30 seconds after a first failed check or a failed
// real send, following a first failed check or a failed real send. The verdict fails
// after two failed checks in a row and clears when a check passes; real sends
// never change it.
func (a *Client) EmailHealth() (checkedAt time.Time, err error) {
	return a.scope.engine.EmailHealth()
}

// SMSAvailable is EmailAvailable for Deps.SMS and phone flows.
func (a *Client) SMSAvailable() bool { return a.scope.engine.SMSAvailable() }

// SMSHealth is EmailHealth for Deps.SMS.
func (a *Client) SMSHealth() (checkedAt time.Time, err error) { return a.scope.engine.SMSHealth() }

// Probe checks one optional dependency or degraded feature (Client.Probes).
type Probe = engine.Probe

// Ready reports whether AuthKit can serve: PostgreSQL answers, River runs
// (AuthKit's own since Start, or the host's fleet bound to RiverJobs), and a
// signing deployment holds an active key. Optional dependencies never fail
// it; see Probes.
func (a *Client) Ready(ctx context.Context) error { return a.scope.engine.Ready(ctx) }

// Probes lists AuthKit's optional dependencies and degraded features for the
// host's dependency supervisor. None fails Ready: while one fails, only the
// features that need it are refused. authkit_config fails while a survivable
// configuration problem is in force (each was logged at New and switched off
// or defaulted only what it concerns); authkit_email and authkit_sms report
// the senders' health verdicts (EmailHealth); authkit_redis pings Deps.Redis (limits
// and spent DPoP proofs are per process while it fails); authkit_two_factor
// fails while someone must hold MFA but no second factor can be enrolled;
// authkit_issuer_keys fails naming each remote issuer whose JWKS did not
// load (only its tokens are refused); authkit_provider_<name> fails while
// that identity provider is disabled by its configuration or its discovery
// fails (only its sign-ins are refused).
func (a *Client) Probes() []Probe { return a.scope.engine.Probes() }

// TwoFactorMethods are the second factors a user can enroll now, as GET
// /capabilities lists them: enabled by Config.TwoFactor, with their
// dependency present (Deps.Email and Deps.SMS while healthy, the TOTP key).
// Empty when 2FA is disabled.
func (a *Client) TwoFactorMethods() []iam.TwoFactorMethod {
	return a.scope.engine.TwoFactorMethods()
}

// Handler serves AuthKit's whole HTTP surface; nil when Config.HTTP is zero.
// Mount it at the host root: its paths already include the issuer's path.
func (a *Client) Handler() http.Handler { return a.scope.handler() }

// APIBase is the path the JSON API is served at: {BasePath}{APIPath}/v1,
// "/api/v1" by default. It is "" without Config.HTTP.
func (a *Client) APIBase() string { return a.scope.mount.APIBase() }

// PublicAPIBase is APIBase as clients reach it (beneath the Issuer): what
// DPoP proofs to the API name. "" without HTTP.
func (a *Client) PublicAPIBase() string {
	if a.scope.http == nil || a.scope.mount == nil {
		return ""
	}
	return a.scope.http.PublicURL(a.scope.mount.APIBase())
}

// Routes returns the mounted route catalog, with a HEAD entry per GET route;
// Route.Pattern is its net/http ServeMux pattern.
func (a *Client) Routes() []iam.Route { return a.scope.mount.Routes() }

// Mount registers every route's pattern on mux (a GET pattern also serves
// HEAD), all served by Handler.
func (a *Client) Mount(mux *http.ServeMux) error { return a.scope.mountMux(mux) }

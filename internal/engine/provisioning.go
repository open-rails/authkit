package engine

// SCIM provisioning (Config.Provisioning). The users triggers (migrations
// 0010, 0029) record a provisioning_changes row per target in every
// transaction that changes what a SCIM User shows, and NOTIFY; a listener
// queues the target's run (a due job), which sends its pending users' current
// state in bulk requests and deletes the rows the target accepted. A refused
// user is retried with backoff, an unreachable target as a whole, each run at
// the instant it is due: a failed push stays pending until it lands. A new
// target first queues every account. Nothing sweeps a target's users: work
// follows changes. A selected target receives only the accounts the host
// selects for it (provisioning_selections, whose trigger records a change on
// selecting and deselecting); one it holds that is no longer selected is
// deleted there.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/netguard"
	"github.com/open-rails/authkit/internal/scim"
)

const (
	// provisioningRunBudget bounds one run's sending; the next run goes on.
	provisioningRunBudget = 4 * time.Minute
	// A retry waits provisioningMinBackoff, doubling up to
	// provisioningMaxBackoff.
	provisioningMinBackoff = time.Second
	provisioningMaxBackoff = time.Hour
	// provisioningWindow is how many outbox rows one batch reads.
	provisioningWindow = 1000
	// provisioningSyncPage is how many accounts the initial sync queues per
	// transaction.
	provisioningSyncPage = 5000
	// provisioningRequestTimeout bounds one call to a target.
	provisioningRequestTimeout = time.Minute
	// inProcessBase is the base URL of a Handler target's requests.
	inProcessBase = "http://scim.in-process"
)

// provisioningTarget is a configured target and its client.
type provisioningTarget struct {
	name     string
	tenant   iam.TenantID
	selected bool
	client   *scim.Client
	// invalid disables a misconfigured target (config.TargetInvalid): its
	// changes stay pending.
	invalid error
}

// initProvisioning builds the targets' clients and registers them, so the
// users triggers record changes for them from now on.
func (s *Engine) initProvisioning(ctx context.Context) error {
	if s.pg == nil {
		return nil
	}
	for _, t := range s.cfg.Provisioning {
		if _, err := s.Tenant(ctx, t.TenantID); err != nil {
			return fmt.Errorf("authkit: provisioning target %s tenant: %w", t.Name, err)
		}
		pt := &provisioningTarget{name: t.Name, tenant: t.TenantID, selected: t.Selected, invalid: config.TargetInvalid(t)}
		if pt.invalid == nil {
			pt.client = provisioningClient(t, s.scimHandlers[t.Name])
		}
		s.provisioning = append(s.provisioning, pt)
		_, err := s.q.ProvisioningTargetRegister(ctx, db.ProvisioningTargetRegisterParams{Issuer: s.cfg.Issuer, Name: t.Name, TenantID: t.TenantID.String(), Selected: t.Selected})
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("authkit: provisioning target %s is registered with another tenant or Selected; give it a new name to change either", t.Name)
		}
		if err != nil {
			return fmt.Errorf("authkit: register provisioning target %s: %w", t.Name, err)
		}
	}
	return nil
}

// pruneProvisioningTargets forgets this issuer's targets no longer
// configured, with their pending changes. Only Start runs it: a client
// built for something else never forgets a target.
func (s *Engine) pruneProvisioningTargets(ctx context.Context) error {
	names := make([]string, 0, len(s.provisioning))
	for _, target := range s.provisioning {
		names = append(names, target.name)
	}
	pruned, err := s.q.ProvisioningTargetsPrune(ctx, db.ProvisioningTargetsPruneParams{Issuer: s.cfg.Issuer, Names: names})
	for _, name := range pruned {
		s.log.InfoContext(ctx, "authkit: provisioning target no longer configured; forgotten with its pending changes", "target", name)
	}
	return err
}

func (s *Engine) provisioningTarget(name string) *provisioningTarget {
	for _, t := range s.provisioning {
		if t.name == name {
			return t
		}
	}
	return nil
}

// provisioningClient calls t over HTTP, or handler in process, with its
// credential. Redirects are disabled so bearer/OAuth tokens are never forwarded
// across redirects, and non-loopback targets use netguard's SSRF-guarded
// transport.
func provisioningClient(t config.ProvisioningTarget, handler http.Handler) *scim.Client {
	allowPrivate := config.LoopbackURL(t.URL)
	base := t.URL
	var rt http.RoundTripper
	if handler != nil {
		base, rt = inProcessBase, handlerTransport{handler}
	} else {
		rt = netguard.Transport(allowPrivate)
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch {
	case t.BearerToken != "":
		parsed, _ := url.Parse(base)
		var scheme, host string
		if parsed != nil {
			scheme, host = parsed.Scheme, parsed.Host
		}
		rt = bearerTransport{token: t.BearerToken, scheme: scheme, host: host, base: rt}
	case t.ClientID != "":
		tokenHTTP := netguard.Client(provisioningRequestTimeout, allowPrivate)
		tokenHTTP.CheckRedirect = noRedirect
		src := &discoveredTokenSource{resource: t.URL, id: t.ClientID, secret: t.ClientSecret, http: tokenHTTP, allowInsecure: allowPrivate}
		rt = &oauth2.Transport{Source: oauth2.ReuseTokenSource(nil, src), Base: rt}
	}

	return &scim.Client{
		Base: base,
		HTTP: &http.Client{Transport: rt, Timeout: provisioningRequestTimeout, CheckRedirect: noRedirect},
	}
}

type bearerTransport struct {
	token  string
	scheme string
	host   string
	base   http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL == nil || b.scheme == "" || b.host == "" ||
		!strings.EqualFold(r.URL.Scheme, b.scheme) || !strings.EqualFold(r.URL.Host, b.host) {
		return nil, fmt.Errorf("authkit: provisioning refused to send bearer credential to %v", r.URL)
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// handlerTransport serves a request with an in-process handler.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "127.0.0.1:0"
	if r.Body == nil {
		r.Body = http.NoBody // as a server's request always has one
	}
	w := &responseRecorder{header: http.Header{}}
	t.h.ServeHTTP(w, r)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return &http.Response{
		Status: fmt.Sprintf("%d %s", w.status, http.StatusText(w.status)), StatusCode: w.status,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: w.header,
		Body: io.NopCloser(bytes.NewReader(w.body.Bytes())), ContentLength: int64(w.body.Len()), Request: r,
	}, nil
}

type responseRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *responseRecorder) Header() http.Header { return w.header }

func (w *responseRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *responseRecorder) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(b)
}

// provisioningBackoff is the wait after failures.
func provisioningBackoff(failures int) time.Duration {
	return min(provisioningMinBackoff<<min(max(failures-1, 0), 20), provisioningMaxBackoff)
}

type provisioningArgs struct {
	Schema string `json:"schema"`
	Issuer string `json:"issuer"`
	Target string `json:"target"`
	After  int64  `json:"after,omitempty"`
}

func (provisioningArgs) Kind() string { return "authkit_provisioning" }

func (a provisioningArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: provisioningQueue(a.Schema, a.Issuer), UniqueOpts: dueUnique}
}

func (a provisioningArgs) predecessor() int64 { return a.After }

func (a provisioningArgs) following(id int64) dueArgs { a.After = id; return a }

func (s *Engine) provisioningArgs(t *provisioningTarget) provisioningArgs {
	return provisioningArgs{Schema: s.dbSchema(), Issuer: s.cfg.Issuer, Target: t.name}
}

func provisioningQueue(schema, issuer string) string {
	digest := sha256.Sum256([]byte(schema + "\x00" + issuer))
	return "authkit_provisioning-" + hex.EncodeToString(digest[:20])
}

// registerProvisioning adds the worker and its queue. A target's runs are
// due jobs: the listener and each run schedule them.
func (s *Engine) registerProvisioning(cfg *river.Config) error {
	if err := river.AddWorkerSafely(cfg.Workers, &provisioningWorker{engine: s}); err != nil {
		return err
	}
	if len(s.cfg.Provisioning) == 0 {
		return nil
	}
	queue := provisioningQueue(s.dbSchema(), s.cfg.Issuer)
	if existing, ok := cfg.Queues[queue]; ok && existing.MaxWorkers < 1 {
		return fmt.Errorf("authkit: provisioning queue %q requires workers", queue)
	}
	if _, ok := cfg.Queues[queue]; !ok {
		cfg.Queues[queue] = river.QueueConfig{MaxWorkers: len(s.cfg.Provisioning)}
	}
	return nil
}

type provisioningWorker struct {
	river.WorkerDefaults[provisioningArgs]
	engine *Engine
}

func (w *provisioningWorker) Timeout(*river.Job[provisioningArgs]) time.Duration {
	return provisioningRunBudget + 2*provisioningRequestTimeout
}

func (w *provisioningWorker) Work(ctx context.Context, job *river.Job[provisioningArgs]) error {
	s := w.engine
	if job.Args.Schema != s.dbSchema() || job.Args.Issuer != s.cfg.Issuer {
		return river.JobCancel(errors.New("authkit: provisioning job routed to a different application"))
	}
	if err := awaitPredecessor(ctx, job.Args.After); err != nil {
		return err
	}
	t := s.provisioningTarget(job.Args.Target)
	if t == nil || t.invalid != nil {
		return nil // configured on another build of this issuer, or disabled
	}
	if err := s.runProvisioning(ctx, t); err != nil {
		return err
	}
	next, err := s.provisioningNextRun(ctx, t)
	if err != nil {
		return err
	}
	return s.afterRun(ctx, job.Args, s.provisioningArgs(t), next)
}

// provisioningNextRun is when t next has work: its earliest change's due_at,
// or now while its initial sync is unfinished, none before a backoff's
// retry_at. Nil: none.
func (s *Engine) provisioningNextRun(ctx context.Context, t *provisioningTarget) (*time.Time, error) {
	key := db.ProvisioningTargetParams{Issuer: s.cfg.Issuer, Name: t.name}
	row, err := s.q.ProvisioningTarget(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // pruned
	}
	if err != nil {
		return nil, err
	}
	var next *time.Time
	due, err := s.q.ProvisioningNextDue(ctx, db.ProvisioningNextDueParams{Issuer: key.Issuer, Target: key.Name})
	switch {
	case err == nil:
		next = &due
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	now := s.nowTime()
	if row.SyncedAt == nil {
		next = earliest(next, now)
	}
	if next != nil && row.RetryAt != nil && next.Before(*row.RetryAt) {
		next = row.RetryAt
	}
	return next, nil
}

// runProvisioning is one run for t: the initial sync's queueing, then every
// due change in bulk until none is left or the budget is spent. A failure to reach the target is recorded
// on it, and only a database error fails the job.
func (s *Engine) runProvisioning(ctx context.Context, t *provisioningTarget) error {
	ctx = WithTenant(ctx, t.tenant)
	key := db.ProvisioningTargetParams{Issuer: s.cfg.Issuer, Name: t.name}
	row, err := s.q.ProvisioningTarget(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		// Pruned by a replica running an older configuration.
		if _, err := s.q.ProvisioningTargetRegister(ctx, db.ProvisioningTargetRegisterParams{Issuer: key.Issuer, Name: key.Name, TenantID: t.tenant.String(), Selected: t.selected}); err != nil {
			return err
		}
		row, err = s.q.ProvisioningTarget(ctx, key)
	}
	if err != nil {
		return err
	}
	if row.TenantID != t.tenant.String() {
		return iam.ErrTenantMismatch
	}
	if row.Selected != t.selected {
		return fmt.Errorf("authkit: provisioning target %s is registered with Selected=%t, want %t", t.name, row.Selected, t.selected)
	}
	start := s.nowTime()
	if row.RetryAt != nil && start.Before(*row.RetryAt) {
		return nil
	}
	if row.SyncedAt == nil {
		if err := s.queueInitialSync(ctx, t, row.SyncAfter); err != nil {
			return err
		}
	}
	run := &provisioningRun{engine: s, target: t, deadline: start.Add(provisioningRunBudget), rounds: map[string]int{}}
	_, err = run.deliver(ctx)
	var unreachable *targetError
	if errors.As(err, &unreachable) {
		return s.provisioningFailed(ctx, t, row, unreachable.err)
	}
	if err != nil {
		return err
	}
	return s.q.ProvisioningTargetRan(ctx, db.ProvisioningTargetRanParams{
		Issuer: s.cfg.Issuer, Name: t.name, Clean: run.lastError == "", LastError: nullable(run.lastError),
	})
}

// provisioningFailed records that t could not be reached or refused a whole
// request; the next run waits out the backoff.
func (s *Engine) provisioningFailed(ctx context.Context, t *provisioningTarget, row db.ProvisioningTarget, cause error) error {
	retry := s.nowTime().Add(provisioningBackoff(int(row.Failures) + 1))
	s.log.WarnContext(ctx, "authkit: provisioning target unavailable; will retry", "target", t.name, "attempt", row.Failures+1, "retry_at", retry, "error", cause)
	msg := cause.Error()
	return s.q.ProvisioningTargetFailed(ctx, db.ProvisioningTargetFailedParams{
		Issuer: s.cfg.Issuer, Name: t.name, RetryAt: &retry, LastError: &msg,
	})
}

// queueInitialSync queues every account for a new target, a page per
// transaction, resuming after the last page a previous run queued.
func (s *Engine) queueInitialSync(ctx context.Context, t *provisioningTarget, after *string) error {
	issuer := s.cfg.Issuer
	for {
		done := false
		err := pgx.BeginFunc(ctx, s.pg, func(tx pgx.Tx) error {
			q := s.qtx(tx)
			ids, err := q.ProvisioningSyncPage(ctx, db.ProvisioningSyncPageParams{Issuer: issuer, Target: t.name, After: after, PageSize: provisioningSyncPage})
			if err != nil {
				return err
			}
			if len(ids) < provisioningSyncPage {
				done = true
				return q.ProvisioningSyncDone(ctx, db.ProvisioningSyncDoneParams{Issuer: issuer, Name: t.name})
			}
			last := ids[0]
			for _, id := range ids {
				last = max(last, id) // canonical lowercase uuids sort as their bytes
			}
			after = &last
			return q.ProvisioningSyncAdvance(ctx, db.ProvisioningSyncAdvanceParams{Issuer: issuer, Name: t.name, After: last})
		})
		if err != nil || done {
			return err
		}
	}
}

// ProvisionUsers selects the accounts among userIDs for the selected target
// named target: each is sent to it and kept current there. An account of
// another tenant, unknown, malformed or selected already is skipped.
func (s *Engine) ProvisionUsers(ctx context.Context, target string, userIDs []string) error {
	t, ids, err := s.selection(target, userIDs)
	if err != nil || len(ids) == 0 {
		return err
	}
	return s.q.ProvisioningSelect(ctx, db.ProvisioningSelectParams{Issuer: s.cfg.Issuer, Target: t.name, Users: ids})
}

// DeprovisionUsers ends the selection of the accounts among userIDs for the
// selected target named target: each it holds is deleted there.
func (s *Engine) DeprovisionUsers(ctx context.Context, target string, userIDs []string) error {
	t, ids, err := s.selection(target, userIDs)
	if err != nil || len(ids) == 0 {
		return err
	}
	return s.q.ProvisioningDeselect(ctx, db.ProvisioningDeselectParams{Issuer: s.cfg.Issuer, Target: t.name, Users: ids})
}

// selection is the selected target named name and the well-formed ids among
// userIDs.
func (s *Engine) selection(name string, userIDs []string) (*provisioningTarget, []string, error) {
	if err := s.requirePG(); err != nil {
		return nil, nil, err
	}
	t := s.provisioningTarget(name)
	switch {
	case t == nil:
		return nil, nil, fmt.Errorf("authkit: no provisioning target %q is configured", name)
	case !t.selected:
		return nil, nil, fmt.Errorf("authkit: provisioning target %q receives every account; set Selected to choose them", name)
	}
	ids := make([]string, 0, len(userIDs))
	for _, id := range userIDs {
		if id, ok := canonicalUUID(id); ok {
			ids = append(ids, id)
		}
	}
	return t, ids, nil
}

// ProvisioningTargets reports each configured target's delivery.
func (s *Engine) ProvisioningTargets(ctx context.Context) ([]iam.ProvisioningTarget, error) {
	out := []iam.ProvisioningTarget{}
	if len(s.provisioning) == 0 {
		return out, nil
	}
	selected, scopeErr := s.tenantID(ctx)
	if scopeErr != nil && !errors.Is(scopeErr, iam.ErrTenantRequired) {
		return nil, scopeErr
	}
	names := make([]string, 0, len(s.provisioning))
	for _, t := range s.provisioning {
		if scopeErr == nil && t.tenant != selected {
			continue
		}
		names = append(names, t.name)
	}
	if len(names) == 0 {
		return out, nil
	}
	rows, err := s.q.ProvisioningTargetStatuses(ctx, db.ProvisioningTargetStatusesParams{Issuer: s.cfg.Issuer, Names: names})
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		configured := s.provisioningTarget(r.Name)
		if configured == nil {
			continue
		}
		target := iam.ProvisioningTarget{
			TenantID: configured.tenant, Name: r.Name, SyncedAt: r.SyncedAt, LastSuccessAt: r.LastSuccessAt,
			FailingSince: r.FailingSince, LastError: r.LastError, Backlog: int(r.Backlog),
		}
		if t := s.provisioningTarget(r.Name); t != nil && t.invalid != nil {
			msg := t.invalid.Error()
			target.LastError = &msg
		}
		out = append(out, target)
	}
	return out, nil
}

// scimUser is u as a SCIM User at asOf, externalId its id: its user info
// (accountUserInfo), userName its username or else its id, whether it is
// usable, and meta.lastModified, when that last changed (a target keeps the
// newest of what it is told).
func scimUser(u db.User, asOf time.Time) scim.User {
	active := u.DeletedAt == nil && !banInForce(u.Banned, u.BannedUntil, asOf)
	modified := u.ProfileUpdatedAt
	if u.BannedUntil != nil && u.BannedUntil.After(modified) && !u.BannedUntil.After(asOf) {
		modified = *u.BannedUntil // a temporary ban ended: active changed then
	}
	modified = modified.UTC()
	c := accountUserInfo(u)
	out := scim.User{
		Schemas: []string{scim.SchemaUser}, ExternalID: u.ID, UserName: c.Username, Active: &active,
		Meta: &scim.Meta{ResourceType: "User", LastModified: &modified},
	}
	if out.UserName == "" {
		out.UserName = u.ID
	}
	if c.Name != "" {
		out.Name, out.DisplayName = &scim.Name{Formatted: c.Name}, c.Name
	}
	if c.Email != "" {
		out.Emails = []scim.Email{{Value: c.Email, Primary: true}}
	}
	return out
}

// discoveredTokenSource gets client-credentials tokens for resource from the
// token endpoint its metadata names: the protected-resource metadata (RFC
// 9728) gives the authorization server and scopes, whose metadata (RFC 8414)
// gives the endpoint. Discovery is retried until it succeeds once.
type discoveredTokenSource struct {
	resource, id, secret string
	http                 *http.Client
	allowInsecure        bool

	mu  sync.Mutex
	src oauth2.TokenSource
}

func (d *discoveredTokenSource) Token() (*oauth2.Token, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.src == nil {
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, d.http)
		endpoint, scopes, err := discoverTokenEndpoint(ctx, d.http, d.resource, d.allowInsecure)
		if err != nil {
			return nil, fmt.Errorf("authkit: provisioning token endpoint for %s: %w", d.resource, err)
		}
		creds := clientcredentials.Config{ClientID: d.id, ClientSecret: d.secret, TokenURL: endpoint, Scopes: scopes, EndpointParams: url.Values{"resource": {d.resource}}}
		d.src = creds.TokenSource(ctx)
	}
	return d.src.Token()
}

// validDiscoveredURL requires https (or loopback http when allowInsecure is
// true for a loopback target) without userinfo or fragments.
func validDiscoveredURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q is not a valid URL", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowInsecure && u.Scheme == "http" && config.LoopbackURL(raw) {
		return nil
	}
	return fmt.Errorf("%q must use https", raw)
}

// discoverTokenEndpoint reads resource's protected-resource metadata (RFC
// 9728 §3), which must name resource itself, then its first authorization
// server's metadata (RFC 8414 §3), which must name that server.
func discoverTokenEndpoint(ctx context.Context, c *http.Client, resource string, allowInsecure bool) (string, []string, error) {
	if err := validDiscoveredURL(resource, allowInsecure); err != nil {
		return "", nil, err
	}
	var pr struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := getWellKnown(ctx, c, resource, "oauth-protected-resource", &pr); err != nil {
		return "", nil, err
	}
	if strings.TrimRight(pr.Resource, "/") != strings.TrimRight(resource, "/") || len(pr.AuthorizationServers) == 0 {
		return "", nil, fmt.Errorf("protected-resource metadata names resource %q and %d authorization servers", pr.Resource, len(pr.AuthorizationServers))
	}
	issuer := pr.AuthorizationServers[0]
	if err := validDiscoveredURL(issuer, allowInsecure); err != nil {
		return "", nil, fmt.Errorf("authorization server %w", err)
	}
	var as struct {
		Issuer        string `json:"issuer"`
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := getWellKnown(ctx, c, issuer, "oauth-authorization-server", &as); err != nil {
		return "", nil, err
	}
	if as.Issuer != issuer || as.TokenEndpoint == "" {
		return "", nil, fmt.Errorf("authorization server metadata names issuer %q and token endpoint %q", as.Issuer, as.TokenEndpoint)
	}
	if err := validDiscoveredURL(as.TokenEndpoint, allowInsecure); err != nil {
		return "", nil, fmt.Errorf("token endpoint %w", err)
	}
	return as.TokenEndpoint, pr.ScopesSupported, nil
}

// getWellKnown decodes the well-known document name of id: the suffix goes
// between the host and id's path (RFC 8615, as RFC 8414 §3.1 and RFC 9728
// §3.1 place it).
func getWellKnown(ctx context.Context, c *http.Client, id, name string, out any) error {
	u, err := url.Parse(id)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not a URL", id)
	}
	u.Path = "/.well-known/" + name + strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		_ = res.Body.Close()
	}()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}

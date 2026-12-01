//go:build inbox_rehearsal

package main

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/authtest"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/notify"
	riverhelpers "github.com/open-rails/helpers/river"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

const (
	appA          = "00000000-0000-4000-8000-000000000102"
	appB          = "00000000-0000-4000-8000-000000000103"
	merchant      = "00000000-0000-4000-8000-000000000401"
	doujinsIssuer = "https://doujins.example"
	hentaiIssuer  = "https://hentai0.example"
)

func TestLegacyInboxRehearsal(t *testing.T) {
	ctx := t.Context()
	dsn, executable := os.Getenv("AUTHKIT_TEST_DATABASE_URL"), os.Getenv("AUTHKIT_LEGACY_SOURCE_BINARY")
	if dsn == "" || executable == "" {
		t.Fatal("the rehearsal requires disposable PostgreSQL and the released source fixture binary")
	}
	pool, err := pgxpool.New(ctx, dsn)
	check(t, err)
	t.Cleanup(pool.Close)
	roles := authkit.NewRoles(authkit.APIKeys)
	perm := roles.Tenant.Permission("notifications", "publish")
	role := roles.Tenant.Role("notificationpublisher", perm)
	doujins, _ := authtest.New(t,
		authtest.WithDeps(func(d *authkit.Deps) { d.Postgres = pool }),
		authtest.WithConfig(func(c *authkit.Config) {
			c.Database = authkit.DatabaseConfig{Schema: "rebuilt_profiles", RiverSchema: "rebuilt_river"}
			c.Roles, c.Issuer = roles, doujinsIssuer
		}),
	)
	hentai := authtest.Replica(t, doujins, authtest.WithConfig(func(c *authkit.Config) { c.Issuer = hentaiIssuer }))
	tenant := doujins.TenantID()
	user := authtest.NewUser(t, doujins)
	appErased := authtest.NewUser(t, doujins)
	accountErased := authtest.NewUser(t, doujins)

	cmd := exec.CommandContext(ctx, executable, tenant.String(), user.ID, appErased.ID, accountErased.ID)
	cmd.Env = append(os.Environ(), "AUTHKIT_LEGACY_SOURCE_URL="+dsn)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed released v1.50.0 schema and River job: %v\n%s", err, output)
	}

	c := configuration{
		LegacySchema: "account_notifications", LegacyAccountSchema: "legacy_profiles", DestinationSchema: "rebuilt_profiles",
		Tenant: tenant.String(),
		Apps: []appMapping{
			{AppID: appA, Issuer: doujinsIssuer, LegacyOrigins: []notify.OriginScope{{System: "contentkit", Scope: "doujins"}}},
			{AppID: appB, Issuer: hentaiIssuer, LegacyOrigins: []notify.OriginScope{{System: "contentkit", Scope: "hentai0"}}},
		},
		SharedLegacyOrigins: []notify.OriginScope{{System: "openrails", Scope: merchant}},
	}
	bad := c
	bad.Apps = c.Apps[:1]
	if _, err := adopt(ctx, pool, bad, true); err == nil {
		t.Fatal("adoption accepted an unmapped application")
	}
	if got := count(t, pool, "SELECT count(*) FROM rebuilt_profiles.notify_recipients"); got != 0 {
		t.Fatalf("failed adoption persisted %d guards", got)
	}
	plan, err := adopt(ctx, pool, c, false)
	check(t, err)
	scope, err := doujins.NotificationScope()
	check(t, err)
	if plan.Applied || plan.DestinationScope != scope || plan.LegacyScope != "contentkit:tenant_"+tenant.String() ||
		plan.Receipts != 9 || plan.Recipients != 3 || plan.AppFences != 1 || plan.HiddenReceipts != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if got := count(t, pool, "SELECT count(*) FROM rebuilt_profiles.notify_items"); got != 0 {
		t.Fatalf("preview persisted %d rows", got)
	}
	var originalID, resolvedID string
	var readAt, dismissedAt, resolvedAt time.Time
	var revision int64
	check(t, pool.QueryRow(ctx, `SELECT id,read_at,dismissed_at,revision FROM account_notifications.notify_items
WHERE source_id='archived'`).Scan(&originalID, &readAt, &dismissedAt, &revision))
	check(t, pool.QueryRow(ctx, `SELECT id,resolved_at FROM account_notifications.notify_items
WHERE source_id='resolved'`).Scan(&resolvedID, &resolvedAt))
	report, err := adopt(ctx, pool, c, true)
	check(t, err)
	plan.Applied = true
	if report != plan {
		t.Fatalf("apply differs from preview: %+v", report)
	}
	repeated, err := adopt(ctx, pool, c, true)
	check(t, err)
	if repeated != report {
		t.Fatalf("retry differs: %+v", repeated)
	}
	item, err := doujins.GetNotification(ctx, user.ID, originalID)
	check(t, err)
	if item.AppID != doujinsIssuer || item.Status != notify.StatusNotice || item.ReadAt == nil || !item.ReadAt.Equal(readAt) ||
		item.DismissedAt == nil || !item.DismissedAt.Equal(dismissedAt) || item.Revision != revision ||
		item.ProducerRevision != 2 {
		t.Fatalf("receipt state changed: %+v", item)
	}
	resolved, err := doujins.GetNotification(ctx, user.ID, resolvedID)
	check(t, err)
	if resolved.Status != notify.StatusResolved || resolved.ResolvedAt == nil || !resolved.ResolvedAt.Equal(resolvedAt) {
		t.Fatal("resolved workflow state changed")
	}
	ids(t, doujins, user.ID, "billing-live", "resolved")
	ids(t, hentai, user.ID, "billing-live", "hentai0-live", "unclassified")
	ids(t, doujins, appErased.ID, "billing-continues")
	ids(t, hentai, appErased.ID, "billing-continues", "other-app")

	var queued int64
	check(t, pool.QueryRow(ctx, `SELECT id FROM legacy_river.river_job
WHERE queue='authkit_notifications' AND kind='authkit_notification_delivery' AND state='available'`).Scan(&queued))
	_, err = doujins.Notifications(authkit.NotificationProducer{Name: "contentkit", Origin: notify.OriginScope{System: "contentkit", Scope: "doujins"},
		PermissionGroupID: tenant.String(), Permission: perm.String()})
	check(t, err)
	key, err := doujins.CreateAPIKey(ctx, iam.SystemIdentity(), iam.GroupByID(tenant.String()), iam.NewAPIKey{Name: "legacy-source", Role: role})
	check(t, err)
	server := httptest.NewServer(doujins.Handler())
	t.Cleanup(server.Close)
	delivery, err := authkit.NewNotificationDelivery(pool, "legacy_river",
		map[string]authkit.RemoteNotificationConfig{"doujins": {BaseURL: server.URL + doujins.APIBase(), Producer: "contentkit",
			Token: func(context.Context) (string, error) { return key.Secret, nil }}}, nil)
	check(t, err)
	fleet, err := riverhelpers.New(ctx, pool, &river.Config{Schema: "legacy_river"}, delivery.RiverJobs())
	check(t, err)
	check(t, fleet.Start(context.Background()))
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		check(t, fleet.Stop(stop))
	})
	replay, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for {
		job, err := fleet.JobGet(replay, queued)
		check(t, err)
		if job.State == rivertype.JobStateCompleted {
			break
		}
		if len(job.Errors) > 0 || job.State == rivertype.JobStateDiscarded {
			t.Fatalf("legacy queue replay failed: %+v", job.Errors)
		}
		select {
		case <-replay.Done():
			t.Fatal("legacy queue job did not complete")
		case <-time.After(50 * time.Millisecond):
		}
	}
	after, err := doujins.GetNotification(ctx, user.ID, originalID)
	check(t, err)
	if !reflect.DeepEqual(item, after) {
		t.Fatal("same-revision legacy retry changed the adopted receipt")
	}
	ids(t, doujins, user.ID, "billing-live", "queued", "resolved")
	ids(t, hentai, user.ID, "billing-live", "hentai0-live", "unclassified")
	ids(t, doujins, appErased.ID, "billing-continues")
	ids(t, hentai, appErased.ID, "billing-continues", "other-app")
	ids(t, doujins, accountErased.ID)
	ids(t, hentai, accountErased.ID)
	if got := count(t, pool, "SELECT count(*) FROM account_notifications.notify_items"); got != report.Receipts {
		t.Fatalf("source snapshot changed: %d rows", got)
	}
	t.Logf("adopted %d receipts (%d stayed unclassified), %d recipient guards, %d app fences; exact replay and one v1.50 River job passed", report.Receipts, report.HiddenReceipts, report.Recipients, report.AppFences)
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, query string) int64 {
	t.Helper()
	var n int64
	check(t, pool.QueryRow(t.Context(), query).Scan(&n))
	return n
}

func ids(t *testing.T, client *authkit.Client, userID string, want ...string) {
	t.Helper()
	page, err := client.ListNotifications(t.Context(), userID, notify.ListOptions{})
	check(t, err)
	got := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		got = append(got, item.Origin.ID)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("inbox has origin IDs %v, want %v", got, want)
	}
}

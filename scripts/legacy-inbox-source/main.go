// Released AuthKit binary used only to build disposable rehearsal data.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/notify"
	"github.com/open-rails/authkit/notify/postgres"
)

const (
	appA     = "00000000-0000-4000-8000-000000000102"
	appB     = "00000000-0000-4000-8000-000000000103"
	merchant = "00000000-0000-4000-8000-000000000401"
)

func main() {
	if err := seed(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func seed() error {
	if len(os.Args) != 5 || os.Getenv("AUTHKIT_LEGACY_SOURCE_URL") == "" {
		return fmt.Errorf("expected fixture tenant, recipient, app-erased recipient and erased recipient")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, os.Getenv("AUTHKIT_LEGACY_SOURCE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	tenant, err := iam.ParseTenantID(os.Args[1])
	if err != nil {
		return err
	}
	accountDB := authkit.DatabaseConfig{Schema: "legacy_profiles", RiverSchema: "legacy_river"}
	if err := authkit.Migrate(ctx, pool, accountDB, authkit.MigrationOptions{LegacyTenantID: tenant}); err != nil {
		return err
	}
	for i, recipient := range os.Args[2:] {
		if _, err := pool.Exec(ctx, "INSERT INTO legacy_profiles.users(id,tenant_id,username) VALUES ($1::uuid,$2::uuid,$3)",
			recipient, tenant.String(), fmt.Sprintf("legacy-user-%d", i)); err != nil {
			return err
		}
	}
	scope := "contentkit:tenant_" + tenant.String()
	if err := authkit.MigrateNotifications(ctx, pool, authkit.Config{
		Database: accountDB, DefaultTenantID: tenant,
		Notifications: &authkit.NotificationsConfig{Schema: "account_notifications", AppID: appA, Scopes: map[string]string{tenant.String(): scope}},
	}); err != nil {
		return err
	}
	inbox, err := postgres.New(pool, postgres.Config{Schema: "account_notifications", Scope: scope})
	if err != nil {
		return err
	}
	user, appErased, erased := recipient(os.Args[2]), recipient(os.Args[3]), recipient(os.Args[4])
	archived := message(user, "contentkit", "doujins", "archived", notify.VisibilityApp, appA)
	archived.ActionRequested = true
	resolved := message(user, "contentkit", "doujins", "resolved", notify.VisibilityApp, appA)
	resolved.Status = notify.StatusOpen
	withdrawn := message(user, "contentkit", "doujins", "withdrawn", notify.VisibilityApp, appA)
	withdrawn.Revision, withdrawn.Withdrawn = 4, true
	unclassified := message(user, "contentkit", "hentai0", "unclassified", "", "")
	hidden := message(user, "old-application", "unknown", "hidden", "", "")
	if err := inbox.Apply(ctx, []notify.Mutation{
		archived,
		resolved,
		withdrawn,
		unclassified,
		hidden,
		message(user, "contentkit", "hentai0", "hentai0-live", notify.VisibilityApp, appB),
		message(user, "openrails", merchant, "billing-live", notify.VisibilityTenant, ""),
		message(appErased, "contentkit", "hentai0", "other-app", notify.VisibilityApp, appB),
		message(appErased, "contentkit", "doujins", "erased-app", notify.VisibilityApp, appA),
		message(appErased, "openrails", merchant, "billing-continues", notify.VisibilityTenant, ""),
		message(erased, "contentkit", "doujins", "erased-account", notify.VisibilityApp, appA),
	}); err != nil {
		return err
	}
	var archivedID string
	if err := pool.QueryRow(ctx, `SELECT id FROM account_notifications.notify_items WHERE scope=$1 AND source_id='archived'`, scope).Scan(&archivedID); err != nil {
		return err
	}
	if _, err := inbox.SetRead(ctx, user, archivedID, true); err != nil {
		return err
	}
	if _, err := inbox.SetDismissed(ctx, user, archivedID, true); err != nil {
		return err
	}
	var resolvedID string
	if err := pool.QueryRow(ctx, `SELECT id FROM account_notifications.notify_items WHERE scope=$1 AND source_id='resolved'`, scope).Scan(&resolvedID); err != nil {
		return err
	}
	if _, err := inbox.Transition(ctx, user, resolvedID, 1, notify.StatusResolved); err != nil {
		return err
	}
	if err := inbox.EraseAppRecipient(ctx, appErased, appA, notify.OriginScope{System: "contentkit", Scope: "doujins"}); err != nil {
		return err
	}
	if err := inbox.EraseRecipient(ctx, erased); err != nil {
		return err
	}
	// V1.50 writes the actual immutable River envelope. A current receiver
	// with a newly configured destination will resume the persisted work.
	delivery, err := authkit.NewNotificationDelivery(pool, accountDB.RiverSchema, map[string]authkit.RemoteNotificationConfig{
		"doujins": {BaseURL: "http://127.0.0.1:1/auth/v1", Producer: "contentkit", Token: func(context.Context) (string, error) {
			return "", fmt.Errorf("the old fixture only enqueues")
		}},
	})
	if err != nil {
		return err
	}
	publisher, err := delivery.Publisher("doujins")
	if err != nil {
		return err
	}
	return publisher.Publish(ctx, []notify.Publication{
		{RecipientID: user.ID, ID: archived.Origin.ID, Revision: archived.Revision, Kind: archived.Kind, Data: archived.Data, CreatedAt: archived.CreatedAt, ActionRequested: true},
		{RecipientID: user.ID, ID: "queued", Revision: 2, Kind: "notice", CreatedAt: archiveTime()},
		{RecipientID: user.ID, ID: "withdrawn", Revision: 3, Kind: "notice", CreatedAt: archiveTime()},
		{RecipientID: appErased.ID, ID: "erased-app", Revision: 2, Kind: "notice", CreatedAt: archiveTime()},
		{RecipientID: erased.ID, ID: "erased-account", Revision: 2, Kind: "notice", CreatedAt: archiveTime()},
	})
}

func recipient(id string) notify.Recipient {
	return notify.Recipient{Audience: notify.AudienceUser, ID: id}
}

func archiveTime() time.Time {
	return time.Date(2026, 11, 22, 15, 3, 1, 123456000, time.UTC)
}

func message(r notify.Recipient, system, scope, id string, v notify.Visibility, app string) notify.Mutation {
	return notify.Mutation{Revision: 2, Input: notify.Input{
		Recipient: r, Origin: notify.Origin{System: system, Scope: scope, ID: id}, Kind: "notice",
		Data: json.RawMessage(`{"exact":9007199254740993,"label":"rehearsal"}`), CreatedAt: archiveTime(), Visibility: v, AppID: app,
	}}
}

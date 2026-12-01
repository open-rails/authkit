package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit/notify"
	notifypg "github.com/open-rails/authkit/notify/postgres"
)

type appMapping struct {
	AppID         string               `json:"legacy_app_id"`
	Issuer        string               `json:"issuer"`
	LegacyOrigins []notify.OriginScope `json:"legacy_origins"`
}

type configuration struct {
	LegacySchema        string               `json:"legacy_inbox_schema"`
	LegacyAccountSchema string               `json:"legacy_account_schema"`
	DestinationSchema   string               `json:"destination_account_schema"`
	Tenant              string               `json:"tenant_id"`
	Apps                []appMapping         `json:"apps"`
	SharedLegacyOrigins []notify.OriginScope `json:"shared_legacy_origins"`
}

type adoptionReport struct {
	LegacyScope      string `json:"legacy_scope"`
	DestinationScope string `json:"destination_scope"`
	Recipients       int64  `json:"recipients"`
	AppFences        int64  `json:"app_fences"`
	Receipts         int64  `json:"receipts"`
	HiddenReceipts   int64  `json:"unclassified_receipts"`
	Applied          bool   `json:"applied"`
}

func canonicalUUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (c configuration) validate() error {
	for _, schema := range []string{c.LegacySchema, c.LegacyAccountSchema, c.DestinationSchema} {
		if schema == "" || len(schema) > 63 || schema != strings.TrimSpace(schema) || strings.ContainsRune(schema, 0) {
			return errors.New("an explicit PostgreSQL schema name is required")
		}
	}
	if c.LegacySchema == c.DestinationSchema || !canonicalUUID(c.Tenant) || len(c.Apps) == 0 {
		return errors.New("distinct inbox schemas, a canonical tenant ID and app mappings are required")
	}
	ids, issuers := map[string]bool{}, map[string]bool{}
	origins := map[notify.OriginScope]bool{}
	checkOrigins := func(scope []notify.OriginScope) error {
		for _, origin := range scope {
			if origin.System == "" || origin.Scope == "" || origins[origin] {
				return errors.New("legacy origins must be exact and mapped only once")
			}
			origins[origin] = true
		}
		return nil
	}
	for _, app := range c.Apps {
		u, err := url.Parse(app.Issuer)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(app.Issuer, "/") ||
			!canonicalUUID(app.AppID) || ids[app.AppID] || issuers[app.Issuer] {
			return errors.New("app mappings require distinct canonical UUIDs and distinct AuthKit issuer URLs")
		}
		ids[app.AppID], issuers[app.Issuer] = true, true
		if err := checkOrigins(app.LegacyOrigins); err != nil {
			return err
		}
	}
	return checkOrigins(c.SharedLegacyOrigins)
}

func qualified(schema, table string) string {
	return pgx.Identifier{schema, table}.Sanitize()
}

type inboxTable struct {
	name, columns, identity string
}

var inboxTables = []inboxTable{
	{"notify_recipients", "audience,recipient,erased_at,revision", "dst.audience=src.audience AND dst.recipient=src.recipient"},
	{"notify_app_erasures", "audience,recipient,app_id,source,source_scope,erased_at",
		"dst.audience=src.audience AND dst.recipient=src.recipient AND dst.app_id=src.app_id AND dst.source=src.source AND dst.source_scope=src.source_scope"},
	{"notify_items", "id,audience,recipient,source,source_scope,source_id,kind,data,created_at,read_at,status,severity,resolved_at,updated_at,revision,action_requested,source_subject,dismissed_at,visibility,app_id,producer_revision,withdrawn,producer_hash", "dst.id=src.id"},
}

func adopt(ctx context.Context, pool *pgxpool.Pool, c configuration, apply bool) (adoptionReport, error) {
	var report adoptionReport
	if err := c.validate(); err != nil {
		return report, err
	}
	if err := notifypg.Validate(ctx, pool, c.DestinationSchema); err != nil {
		return report, fmt.Errorf("validate rebuilt inbox: %w", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return report, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var legacyVersions []int32
	if err := tx.QueryRow(ctx, "SELECT array_agg(version ORDER BY version) FROM "+
		qualified(c.LegacySchema, "notify_migrations")).Scan(&legacyVersions); err != nil {
		return report, fmt.Errorf("read legacy inbox migration ledger: %w", err)
	}
	if !slices.Equal(legacyVersions, []int32{1, 2, 3, 4, 5, 6}) {
		return report, errors.New("expected the complete AuthKit v1.50 inbox migration chain")
	}
	err = tx.QueryRow(ctx, "SELECT scope FROM "+qualified(c.LegacySchema, "account_inbox_scopes")+
		" WHERE tenant_id=$1::uuid AND account_schema=$2", c.Tenant, c.LegacyAccountSchema).Scan(&report.LegacyScope)
	if err != nil {
		return report, fmt.Errorf("verify source inbox tenant binding: %w", err)
	}
	report.DestinationScope = "authkit:" + c.Tenant
	var tenantExists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM "+qualified(c.DestinationSchema, "tenants")+
		" WHERE id=$1::uuid)", c.Tenant).Scan(&tenantExists); err != nil {
		return report, err
	}
	if !tenantExists {
		return report, errors.New("rebuild the destination account tenant before copying its inbox")
	}
	if err := stage(ctx, tx, c, report.LegacyScope); err != nil {
		return report, err
	}
	var missingAccounts int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM notify_items_stage i WHERE i.audience <> 'user' OR NOT EXISTS ("+
		"SELECT 1 FROM "+qualified(c.DestinationSchema, "users")+" u WHERE u.id::text=i.recipient AND u.tenant_id=$1::uuid)", c.Tenant).Scan(&missingAccounts); err != nil {
		return report, err
	}
	if missingAccounts != 0 {
		return report, fmt.Errorf("%d legacy receipts lack their original recipient in the rebuilt account tenant", missingAccounts)
	}
	if err := mapVisibility(ctx, tx, c); err != nil {
		return report, err
	}
	if err := rehash(ctx, tx); err != nil {
		return report, err
	}
	counts := []*int64{&report.Recipients, &report.AppFences, &report.Receipts}
	for i, table := range inboxTables {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table.name+"_stage").Scan(counts[i]); err != nil {
			return report, err
		}
		if err := copyTable(ctx, tx, c.DestinationSchema, report.DestinationScope, table); err != nil {
			return report, err
		}
	}
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM notify_items_stage WHERE visibility=''").Scan(&report.HiddenReceipts); err != nil {
		return report, err
	}
	if apply {
		if err := tx.Commit(ctx); err != nil {
			return report, err
		}
		report.Applied = true
	}
	return report, nil
}

func stage(ctx context.Context, tx pgx.Tx, c configuration, legacyScope string) error {
	// Take the guard tables before the receipt tables, matching publisher order.
	// The runbook stops all writers, including writers outside these schemas.
	for _, table := range inboxTables {
		pair := []string{qualified(c.LegacySchema, table.name), qualified(c.DestinationSchema, table.name)}
		slices.Sort(pair)
		if _, err := tx.Exec(ctx, "LOCK TABLE "+strings.Join(pair, ",")+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TEMP TABLE "+table.name+"_stage ON COMMIT DROP AS SELECT "+table.columns+
			" FROM "+qualified(c.LegacySchema, table.name)+" WHERE scope=$1", legacyScope); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, "ALTER TABLE notify_items_stage ADD COLUMN old_visibility text, ADD COLUMN old_app_id text; "+
		"UPDATE notify_items_stage SET old_visibility=visibility, old_app_id=app_id; "+
		"CREATE UNIQUE INDEX ON notify_items_stage(id)")
	return err
}

func mapVisibility(ctx context.Context, tx pgx.Tx, c configuration) error {
	for _, app := range c.Apps {
		if _, err := tx.Exec(ctx, "UPDATE notify_items_stage SET app_id=$1 WHERE visibility='app' AND app_id=$2", app.Issuer, app.AppID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE notify_app_erasures_stage SET app_id=$1 WHERE app_id=$2", app.Issuer, app.AppID); err != nil {
			return err
		}
		for _, origin := range app.LegacyOrigins {
			if _, err := tx.Exec(ctx, "UPDATE notify_items_stage SET visibility='app',app_id=$1 WHERE visibility='' AND source=$2 AND source_scope=$3",
				app.Issuer, origin.System, origin.Scope); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE notify_app_erasures_stage SET app_id=$1 WHERE app_id='' AND source=$2 AND source_scope=$3",
				app.Issuer, origin.System, origin.Scope); err != nil {
				return err
			}
		}
	}
	for _, origin := range c.SharedLegacyOrigins {
		if _, err := tx.Exec(ctx, "UPDATE notify_items_stage SET visibility='tenant' WHERE visibility='' AND source=$1 AND source_scope=$2",
			origin.System, origin.Scope); err != nil {
			return err
		}
	}
	issuers := make([]string, 0, len(c.Apps))
	for _, app := range c.Apps {
		issuers = append(issuers, app.Issuer)
	}
	var unmapped int64
	if err := tx.QueryRow(ctx, `SELECT
(SELECT count(*) FROM notify_items_stage WHERE visibility='app' AND NOT app_id=ANY($1::text[])) +
(SELECT count(*) FROM notify_app_erasures_stage WHERE app_id<>'' AND NOT app_id=ANY($1::text[]))`, issuers).Scan(&unmapped); err != nil {
		return err
	}
	if unmapped != 0 {
		return fmt.Errorf("%d inbox items or erasure fences have no trusted app mapping", unmapped)
	}
	return nil
}

func copyTable(ctx context.Context, tx pgx.Tx, schema, scope string, table inboxTable) error {
	dst := qualified(schema, table.name)
	src := table.name + "_stage"
	if _, err := tx.Exec(ctx, "INSERT INTO "+dst+"(scope,"+table.columns+") SELECT $1,"+table.columns+
		" FROM "+src+" src WHERE NOT EXISTS (SELECT 1 FROM "+dst+" dst WHERE dst.scope=$1 AND "+table.identity+")", scope); err != nil {
		return fmt.Errorf("copy %s: %w", table.name, err)
	}
	selected := "SELECT " + table.columns + " FROM " + src
	existing := "SELECT " + table.columns + " FROM " + dst + " WHERE scope=$1"
	var differs bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (("+selected+" EXCEPT "+existing+") UNION ALL ("+
		existing+" EXCEPT "+selected+"))", scope).Scan(&differs); err != nil {
		return err
	}
	if differs {
		return fmt.Errorf("destination %s differs from the legacy copy for this tenant", table.name)
	}
	return nil
}

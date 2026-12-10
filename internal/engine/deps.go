package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/dpop"
	"github.com/open-rails/authkit/internal/pgsession"
)

func (s *Engine) applyDeps(d config.Deps) error {
	if d.Postgres != nil {
		pool, err := schemaPool(d.Postgres, s.dbSchema())
		if err != nil {
			return err
		}
		s.pg = pool
		s.q = db.New(pool)
		s.readPG = pool
		s.readQ = s.q
		if d.PostgresRead != nil {
			readPool, err := schemaPool(d.PostgresRead, s.dbSchema())
			if err != nil {
				return err
			}
			s.readPG = readPool
			s.readQ = db.New(readPool)
		}
		// Flows read and claim ephemeral state while holding a transaction's
		// connection. A separate small pool keeps those single statements from
		// waiting on connections held by the transactions waiting on them.
		ephemeralPool, err := schemaPool(d.Postgres, s.dbSchema(), func(c *pgxpool.Config) {
			c.MaxConns = max(2, c.MaxConns/4)
			c.MinConns = 0
			c.MaxConnIdleTime = time.Minute
		})
		if err != nil {
			return err
		}
		s.ephemeral = &ephemeralKV{pool: ephemeralPool, q: db.New(ephemeralPool), tenant: s.tenantID}
		if d.PostgresSession != nil {
			s.session = d.PostgresSession.Copy()
		}
	}
	s.redis = d.Redis
	s.replays = dpop.NewReplays(d.Redis, d.Replays, s.log)
	s.replayStore = d.Replays
	s.resourceHosts = d.ResourceHosts
	s.scimHandlers = d.SCIMHandlers
	s.applyProviders(d.Providers)
	s.email, s.sms = d.Email, d.SMS
	if d.Email == nil && s.cfg.HTTP != nil {
		s.degrade(errors.New("authkit: Deps.Email is not set, so email verification, password reset and email codes answer email_unavailable"))
	}
	s.entitlements, s.entitlementHolders = d.Entitlements, d.EntitlementHolders
	s.onPurge = d.OnPurge
	s.oauthGrants = d.OAuthGrants
	s.nameAdmission = d.NameAdmission
	s.deletionCheck = d.DeletionCheck
	s.consentRevocationCheck = d.ConsentRevocationCheck
	s.groupNameHook = d.GroupName
	s.passkeyTopOrigin = d.PasskeyTopOrigin
	return nil
}

// dialSession opens a connection of its own for what a transaction pooler
// cannot carry, LISTEN and session advisory locks: from
// Deps.PostgresSession, else from the pool's configuration.
func (s *Engine) dialSession(ctx context.Context) (*pgx.Conn, error) {
	if s.session != nil {
		return pgsession.Dial(ctx, s.session)
	}
	return pgsession.Dial(ctx, s.pg.Config())
}

// schemaPool creates an AuthKit-owned pool whose every connection resolves
// unqualified AuthKit SQL against schema, followed by public. The caller's
// pool is never modified: hosts commonly share it with unrelated queries,
// and changing its search_path would leak AuthKit's namespace into those
// queries. The clone preserves the host pool's connection hooks, then applies
// the AuthKit search_path after the host's AfterConnect hook has run. The
// search_path is a startup parameter, which a transaction pooler keeps per
// client; the session SET only re-asserts the same value.
func schemaPool(source *pgxpool.Pool, schema string, tune ...func(*pgxpool.Config)) (*pgxpool.Pool, error) {
	if source == nil {
		return nil, nil
	}
	cfg := source.Config().Copy()
	if cfg == nil || cfg.ConnConfig == nil {
		return nil, fmt.Errorf("authkit: Postgres pool has no connection configuration")
	}
	for _, t := range tune {
		t(cfg)
	}
	searchPath := pgx.Identifier{schema}.Sanitize() + ", public"
	setSearchPath := func(cc *pgx.ConnConfig) {
		if cc.RuntimeParams == nil {
			cc.RuntimeParams = make(map[string]string)
		}
		cc.RuntimeParams["search_path"] = searchPath
	}
	setSearchPath(cfg.ConnConfig)
	beforeConnect := cfg.BeforeConnect
	cfg.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
		if beforeConnect != nil {
			if err := beforeConnect(ctx, cc); err != nil {
				return err
			}
		}
		setSearchPath(cc)
		return nil
	}
	afterConnect := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		return db.New(conn).SetSearchPath(ctx, db.SetSearchPathParams{SearchPath: searchPath})
	}
	return pgxpool.NewWithConfig(context.Background(), cfg)
}

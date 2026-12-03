package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/internal/cursor"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/helpers/eventlog"
	eventpg "github.com/open-rails/helpers/eventlog/postgres"
)

type eventLogCursor struct {
	Version  int      `json:"v"`
	Epoch    string   `json:"e"`
	Scope    string   `json:"s"`
	Types    []string `json:"k"`
	Position int64    `json:"p"`
	EventID  string   `json:"i"`
}

func eventLogScope(tenant iam.TenantID) string {
	if tenant.IsZero() {
		return "authority"
	}
	return tenant.String()
}

// appendEventLog queues immutable facts in the mutation transaction. Shared
// deferred flush locks all touched scopes in order and allocates positions only
// at commit, including when a transaction appends in several calls.
func (s *Engine) appendEventLog(ctx context.Context, tx pgx.Tx, events []iam.Event) error {
	for _, e := range events {
		id, err := uuid.Parse(e.ID)
		if err != nil {
			return fmt.Errorf("authkit: invalid event ID: %w", err)
		}
		payload, err := json.Marshal(e)
		if err != nil {
			return err
		}
		store, err := eventpg.New(s.pg, eventpg.Config{Schema: s.dbSchema(), Source: "authkit", Scope: eventLogScope(e.TenantID)})
		if err != nil {
			return err
		}
		if err = store.AppendTx(ctx, tx, eventlog.Event{ID: id.String(), Source: "authkit", Type: string(e.Type), Version: e.Version, OccurredAt: e.OccurredAt, Subject: eventlog.Subject{Type: string(e.SubjectKind), ID: e.SubjectID}, Data: payload}); err != nil {
			return err
		}
	}
	return nil
}

// ListEvents reads one authorized scope using shared paging and the historical
// AuthKit cursor codec. Product authorization remains outside shared storage.
func (s *Engine) ListEvents(ctx context.Context, query iam.EventQuery) (iam.EventPage, error) {
	out := iam.EventPage{Events: []iam.Event{}, RetentionSeconds: int64(config.Tuned(s.cfg).EventRetention / time.Second)}
	if err := s.requirePG(); err != nil {
		return out, err
	}
	scope := "authority"
	if !query.Authority {
		tenant, err := s.tenantID(ctx)
		if err != nil {
			return out, err
		}
		scope = tenant.String()
	}
	log := eventlog.Log{Source: "authkit", Scope: scope, Retention: config.Tuned(s.cfg).EventRetention,
		Now: s.nowTime, Codec: authEventCursor{}, SkipFloorBoundary: true,
		ReadSnapshot: func(ctx context.Context, read func(eventlog.Snapshot) error) error {
			tx, err := s.pg.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			if err != nil {
				return err
			}
			defer tx.Rollback(ctx)
			if err := read(&authEventSnapshot{q: s.qtx(tx), scope: scope}); err != nil {
				return err
			}
			return tx.Commit(ctx)
		},
	}
	page, err := log.ListEvents(ctx, eventlog.Query{After: query.After, Types: query.Types, Limit: query.Limit})
	if errors.Is(err, eventlog.ErrExpiredCursor) {
		return out, iam.ErrEventCursorExpired
	}
	if errors.Is(err, eventlog.ErrInvalidCursor) {
		return out, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("after"))
	}
	if errors.Is(err, eventlog.ErrInvalidQuery) {
		param := "type"
		if query.Limit < 0 || query.Limit > eventlog.MaxLimit {
			param = "limit"
		}
		return out, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam(param))
	}
	if err != nil {
		return out, err
	}
	out.NextCursor, out.HasMore, out.RetentionSeconds = page.NextCursor, page.HasMore, page.RetentionSeconds
	for _, record := range page.Events {
		event, err := decodeStoredEvent(record.Data)
		if err != nil {
			return out, err
		}
		event.RecordedAt = record.RecordedAt
		out.Events = append(out.Events, event)
	}
	return out, nil
}

// decodeStoredEvent reads a retained payload. Those stored before 2026-10-22
// name their type only as "kind": delete that fallback after 2027-01-20, when
// the default 90-day retention has pruned the last of them.
func decodeStoredEvent(data []byte) (iam.Event, error) {
	var stored struct {
		iam.Event
		Kind iam.EventKind `json:"kind"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return iam.Event{}, err
	}
	if stored.Type == "" {
		stored.Type = stored.Kind
	}
	return stored.Event, nil
}

type authEventCursor struct{}

func (authEventCursor) Encode(c eventlog.Cursor) string {
	return cursor.Encode(eventLogCursor{Version: 1, Epoch: c.Epoch, Scope: c.Scope, Types: c.Types, Position: c.Position, EventID: c.Boundary})
}
func (authEventCursor) Decode(raw string) (eventlog.Cursor, error) {
	var c eventLogCursor
	if len(raw) > 32768 || cursor.Decode(raw, &c) != nil || c.Version != 1 || c.Position < 0 {
		return eventlog.Cursor{}, eventlog.ErrInvalidCursor
	}
	return eventlog.Cursor{Version: c.Version, Source: "authkit", Scope: c.Scope, Epoch: c.Epoch, Types: c.Types, Position: c.Position, Boundary: c.EventID}, nil
}

type authEventSnapshot struct {
	q      *db.Queries
	scope  string
	cutoff time.Time
}

func (s *authEventSnapshot) Stream(ctx context.Context, cutoff time.Time) (eventlog.Stream, error) {
	s.cutoff = cutoff
	state, err := s.q.EventLogSnapshot(ctx, db.EventLogSnapshotParams{Scope: &s.scope, Cutoff: &cutoff})
	if err != nil {
		return eventlog.Stream{}, err
	}
	stream := eventlog.Stream{Epoch: state.Epoch, Head: eventlog.Position{Number: state.Head}, Floor: eventlog.Position{Number: state.RetainedAfter}}
	if state.Head > state.RetainedAfter {
		stream.Head.ID, err = s.Boundary(ctx, state.Head)
	}
	return stream, err
}
func (s *authEventSnapshot) Boundary(ctx context.Context, position int64) (string, error) {
	id, err := s.q.EventLogPosition(ctx, db.EventLogPositionParams{Scope: s.scope, Position: position})
	if errors.Is(err, pgx.ErrNoRows) {
		err = eventlog.ErrExpiredCursor
	}
	return id, err
}
func (s *authEventSnapshot) Events(ctx context.Context, after int64, types []string, limit int) ([]eventlog.Record, error) {
	if types == nil {
		types = []string{}
	}
	rows, err := s.q.EventLogItems(ctx, db.EventLogItemsParams{Scope: s.scope, AfterPosition: after, Cutoff: s.cutoff, Kinds: types, PageLimit: int64(limit)})
	if err != nil {
		return nil, err
	}
	records := make([]eventlog.Record, 0, len(rows))
	for _, row := range rows {
		payload, err := decodeStoredEvent(row.Payload)
		if err != nil {
			return nil, fmt.Errorf("authkit: decode retained event %s: %w", row.EventID, err)
		}
		if string(payload.Type) != row.Kind {
			return nil, fmt.Errorf("authkit: retained event %s type differs from payload", row.EventID)
		}
		records = append(records, eventlog.Record{Position: row.Position, Event: eventlog.Event{ID: row.EventID, Source: "authkit", Scope: s.scope, Type: row.Kind, Version: payload.Version, OccurredAt: payload.OccurredAt, RecordedAt: row.RecordedAt.UTC(), Data: row.Payload}})
	}
	return records, nil
}

// pruneEventLog uses the existing auth maintenance tick, at most 100 scopes
// and 5,000 rows per scope. It never examines or stores reader progress.
func (s *Engine) pruneEventLog(ctx context.Context) error {
	scopes, err := s.q.EventLogDueScopes(ctx, s.nowTime().Add(-config.Tuned(s.cfg).EventRetention))
	if err != nil {
		return err
	}
	for _, scope := range scopes {
		store, err := eventpg.New(s.pg, eventpg.Config{Schema: s.dbSchema(), Source: "authkit", Scope: scope, Retention: config.Tuned(s.cfg).EventRetention, Now: s.nowTime})
		if err != nil {
			return err
		}
		if _, err = store.Prune(ctx, 5000); err != nil {
			return err
		}
	}
	return nil
}

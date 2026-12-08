package authkit

import (
	"context"
	"encoding/json"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/helpers/eventlog"
)

// EventsClient reads committed tenant and authority event logs.
type EventsClient struct {
	scope *clientScope
}

// Events returns the event log sub-client.
func (a *Client) Events() *EventsClient { return &EventsClient{scope: &a.scope} }

// Events returns the event log sub-client scoped to this tenant.
func (t *TenantClient) Events() *EventsClient { return &EventsClient{scope: &t.scope} }

// List reads retained, committed changes in the selected tenant. The trusted
// host owns authorization, processing and cursor persistence. An explicit
// Authority query reads only authority-wide events, not every tenant. Reads
// register nothing and change no publisher state.
func (c *EventsClient) List(ctx context.Context, q iam.EventQuery) (iam.EventPage, error) {
	return c.scope.engine.ListEvents(c.scope.operationContext(ctx), q)
}

// Reader adapts this client's tenant event log to the shared eventlog.Reader
// interface.
func (c *EventsClient) Reader() eventlog.Reader {
	return c.reader(false)
}

// AuthorityReader adapts this client's authority-wide event log to the shared
// eventlog.Reader interface.
func (c *EventsClient) AuthorityReader() eventlog.Reader {
	return c.reader(true)
}

func (c *EventsClient) reader(authority bool) eventlog.Reader {
	return eventlog.ReaderFunc(func(ctx context.Context, q eventlog.Query) (eventlog.Page, error) {
		normalized, err := eventlog.Normalize(q)
		if err != nil {
			return eventlog.Page{}, err
		}
		page, err := c.List(ctx, iam.EventQuery{
			After:     normalized.After,
			Types:     normalized.Types,
			Limit:     normalized.Limit,
			Authority: authority,
		})
		if err != nil {
			return eventlog.Page{}, err
		}
		return sharedEventPage(page)
	})
}

func sharedEventPage(page iam.EventPage) (eventlog.Page, error) {
	out := eventlog.Page{Events: []eventlog.Event{}, NextCursor: page.NextCursor, HasMore: page.HasMore, RetentionSeconds: page.RetentionSeconds}
	for _, event := range page.Events {
		event.OccurredAt = event.OccurredAt.UTC()
		event.RecordedAt = event.RecordedAt.UTC()
		data, err := json.Marshal(event)
		if err != nil {
			return eventlog.Page{}, err
		}
		scope := event.TenantID.String()
		if scope == "" {
			scope = "authority"
		}
		subject := eventlog.Subject{}
		switch {
		case event.UserID != "":
			subject = eventlog.Subject{Type: "user", ID: event.UserID}
		case event.ApplicationID != "":
			subject = eventlog.Subject{Type: "application", ID: event.ApplicationID}
		case event.GroupID != "":
			subject = eventlog.Subject{Type: "group", ID: event.GroupID}
		}
		out.Events = append(out.Events, eventlog.Event{ID: event.ID, Source: "authkit", Scope: scope, Type: string(event.Type), Version: event.Version, OccurredAt: event.OccurredAt, RecordedAt: event.RecordedAt, Subject: subject, Data: data})
	}
	return out, nil
}

package authkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/notify"
	riverhelpers "github.com/open-rails/helpers/river"
	notifyriver "github.com/open-rails/user-intelligence/notify/river"
)

// RemoteNotificationConfig is one trusted AuthKit publication destination.
// BaseURL includes AuthKit's versioned API base. Producer is the declared remote
// binding name. Credentials are resolved at each attempt and never enter jobs.
type RemoteNotificationConfig struct {
	BaseURL    string
	Producer   string
	Token      func(context.Context) (string, error)
	HTTPClient *http.Client
}

// NotificationDelivery binds CRM delivery to authenticated AuthKit endpoints.
type NotificationDelivery struct {
	delivery *notifyriver.Delivery
}

const NotificationDeliveryQueue = notifyriver.Queue

func NewNotificationDelivery(pool *pgxpool.Pool, riverSchema string, destinations map[string]RemoteNotificationConfig, log *slog.Logger) (*NotificationDelivery, error) {
	transports := make(map[string]notifyriver.Transport, len(destinations))
	for name, target := range destinations {
		u, err := url.Parse(strings.TrimRight(target.BaseURL, "/"))
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Scheme != "https" && u.Scheme != "http") || name == "" ||
			!config.ValidNotificationProducerName(target.Producer) || target.Token == nil {
			return nil, fmt.Errorf("authkit: invalid notification destination %q", name)
		}
		h := http.Client{Timeout: 15 * time.Second}
		if target.HTTPClient != nil {
			h = *target.HTTPClient
		}
		if h.Timeout <= 0 {
			h.Timeout = 15 * time.Second
		}
		h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		target.HTTPClient = &h
		endpoint := u.String() + "/notifications/" + url.PathEscape(target.Producer)
		transports[name] = func(ctx context.Context, changes []notify.Mutation) error {
			return deliverAuthKitNotifications(ctx, endpoint, target, changes)
		}
	}
	delivery, err := notifyriver.NewDelivery(pool, riverSchema, transports, log)
	if err != nil {
		return nil, err
	}
	return &NotificationDelivery{delivery: delivery}, nil
}

func (d *NotificationDelivery) Publisher(name string) (notify.Publisher, error) {
	if d == nil {
		return nil, errors.New("authkit: notification delivery is nil")
	}
	p, err := d.delivery.Publisher(name)
	if err != nil {
		return nil, err
	}
	return remoteAccountPublisher{Publisher: p}, nil
}

func (d *NotificationDelivery) RiverJobs() riverhelpers.Contribution {
	return d.delivery.RiverJobs()
}

type remoteAccountPublisher struct {
	notify.Publisher
}

func (p remoteAccountPublisher) Publish(ctx context.Context, batch []notify.Publication, tx ...pgx.Tx) error {
	if len(batch) > notify.MaxMutations {
		return fmt.Errorf("%w: too many notification mutations", notify.ErrInvalid)
	}
	for _, item := range batch {
		if err := notify.ValidateWithdrawal(notify.Withdrawal{RecipientID: item.RecipientID, ID: item.ID, Revision: item.Revision}); err != nil {
			return err
		}
	}
	return p.Publisher.Publish(ctx, batch, tx...)
}

func (p remoteAccountPublisher) Withdraw(ctx context.Context, batch []notify.Withdrawal, tx ...pgx.Tx) error {
	if len(batch) > notify.MaxMutations {
		return fmt.Errorf("%w: too many notification mutations", notify.ErrInvalid)
	}
	for _, item := range batch {
		if err := notify.ValidateWithdrawal(item); err != nil {
			return err
		}
	}
	return p.Publisher.Withdraw(ctx, batch, tx...)
}

func deliverAuthKitNotifications(ctx context.Context, endpoint string, target RemoteNotificationConfig, changes []notify.Mutation) error {
	data, err := notifyriver.EncodeBatch(changes)
	if err != nil || len(changes) == 0 {
		return err
	}
	token, err := target.Token(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("authkit: notification publisher credential unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := target.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("authkit: notification destination returned HTTP %d", res.StatusCode)
	}
	return nil
}

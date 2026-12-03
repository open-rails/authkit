// Package logsender delivers AuthKit's email and text messages to a log
// instead of a mailbox or phone: a development sender, so local sign-up and
// sign-in codes and links can be read from the log. Anyone reading the log
// can then sign in as those accounts: never use it in production.
//
//	authkit.Deps{Email: logsender.Sender{Logger: log}, SMS: logsender.Sender{Logger: log}}
package logsender

import (
	"context"
	"log/slog"

	"github.com/open-rails/authkit/internal/logx"
	"github.com/open-rails/helpers/message"
)

// Sender logs each message at INFO on Logger (nil is slog.Default()).
type Sender struct{ Logger *slog.Logger }

var _ message.Sender = Sender{}

// Send logs m, its code and link included.
func (s Sender) Send(ctx context.Context, m message.Message) error {
	link := ""
	if m.Link != nil {
		link = m.Link.URL
	}
	logx.Or(s.Logger).InfoContext(ctx, "authkit: message (development log sender)", "category", m.Category,
		"email", m.To.Email, "phone", m.To.Phone, "user_id", m.To.UserID, "code", m.Code(), "link", link)
	return nil
}

// CheckHealth is always healthy.
func (Sender) CheckHealth(context.Context) error { return nil }

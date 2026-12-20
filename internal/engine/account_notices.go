package engine

// Account notices tell an account of a change already committed. They are
// best-effort: a failed or refused send is logged, never the change's error.

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
)

var (
	noticeEmailRe = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	noticePhoneRe = regexp.MustCompile(`\+[1-9]\d{6,14}\b|\(\d{3}\)\s*\d{3}[\s-]\d{4}\b`)
)

// redactDeliveryError scrubs recipient contact details (the known recipient
// address/number when provided, plus any email or phone pattern echoed by the
// provider) from an error string before writing it to logs.
func redactDeliveryError(err error, recipients ...string) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, r := range recipients {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		s = strings.ReplaceAll(s, r, "[redacted]")
		if lower := strings.ToLower(r); lower != r {
			s = strings.ReplaceAll(s, lower, "[redacted]")
		}
	}
	s = noticeEmailRe.ReplaceAllString(s, "[redacted-email]")
	s = noticePhoneRe.ReplaceAllString(s, "[redacted-phone]")
	return s
}

// notifyAccount sends n to u's email, else to its phone.
func (s *Engine) notifyAccount(ctx context.Context, u *db.User, n note) {
	if u == nil {
		return
	}
	n.userID, n.username, n.lang = u.ID, deref(u.Username), s.messageLanguage(ctx, deref(u.PreferredLanguage))
	var (
		err       error
		recipient string
	)
	switch {
	case u.Email != nil && s.email != nil:
		recipient = *u.Email
		err = s.sendEmail(ctx, recipient, n)
	case u.Email == nil && u.PhoneNumber != nil && s.sms != nil:
		recipient = *u.PhoneNumber
		err = s.sendSMS(ctx, recipient, n)
	}
	if err != nil {
		s.log.ErrorContext(ctx, "authkit: account notice failed", "kind", n.kind, "user_id", u.ID, "error", redactDeliveryError(err, recipient))
	}
}

// notifyUser is notifyAccount for the account userID as it is now.
func (s *Engine) notifyUser(ctx context.Context, userID string, n note) {
	u, err := s.getUserByID(ctx, userID)
	if err != nil {
		s.log.ErrorContext(ctx, "authkit: account notice failed", "kind", n.kind, "user_id", userID, "error", err)
		return
	}
	s.notifyAccount(ctx, u, n)
}

// notifyNewSignIn tells the account of the session a new browser opened.
func (s *Engine) notifyNewSignIn(ctx context.Context, u *db.User, in loginSessionInput) {
	if in.NewDevice {
		s.notifyAccount(ctx, u, note{kind: iam.MessageNewSignIn, at: time.Now().UTC(), ip: in.IP, userAgent: in.UserAgent})
	}
}

// notifyContactChanges tells each email or phone that changes replaced or
// removed, on its own channel, whoever changed it.
func (s *Engine) notifyContactChanges(ctx context.Context, userID string, changes []iam.Event) {
	var u *db.User
	for _, c := range changes {
		if c.Previous == "" || c.Type != iam.EventUserEmailChanged && c.Type != iam.EventUserPhoneChanged {
			continue
		}
		if u == nil {
			var err error
			if u, err = s.getUserByID(ctx, userID); err != nil {
				s.notifyContactChanged(userID, err, c.Previous, c.Current)
				return
			}
		}
		n := note{kind: iam.MessageContactChanged, userID: userID, username: deref(u.Username),
			lang: s.messageLanguage(ctx, deref(u.PreferredLanguage)), newAddress: c.Current}
		var err error
		switch {
		case c.Type == iam.EventUserEmailChanged && s.email != nil:
			n.contact = contactEmail
			err = s.sendEmail(ctx, c.Previous, n)
		case c.Type == iam.EventUserPhoneChanged && s.sms != nil:
			n.contact = contactPhone
			err = s.sendSMS(ctx, c.Previous, n)
		}
		s.notifyContactChanged(userID, err, c.Previous, c.Current)
	}
}

package engine

// Account notices tell an account of a change already committed. They are
// best-effort: a failed or refused send is logged, never the change's error.

import (
	"context"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
)

// noticeErrorCode maps a notice error to a fixed, allowlisted classification so
// raw provider error text (which may echo recipient addresses, phone numbers,
// codes, links, or provider secrets) never enters server logs.
func noticeErrorCode(err error) string {
	switch code := errmodel.CodeOf(err); code {
	case errmodel.CodeEmailDeliveryFailed,
		errmodel.CodeSMSDeliveryFailed,
		errmodel.CodeEmailUnavailable,
		errmodel.CodeSMSUnavailable,
		errmodel.CodePhoneNumberNotAllowed,
		errmodel.CodePhoneCountryNotAllowed:
		return code.String()
	default:
		return "notice_failed"
	}
}

// notifyAccount sends n to u's email, else to its phone.
func (s *Engine) notifyAccount(ctx context.Context, u *db.User, n note) {
	if u == nil {
		return
	}
	n.userID, n.username, n.lang = u.ID, deref(u.Username), s.messageLanguage(ctx, deref(u.PreferredLanguage))
	var err error
	switch {
	case u.Email != nil && s.email != nil:
		err = s.sendEmail(ctx, *u.Email, n)
	case u.Email == nil && u.PhoneNumber != nil && s.sms != nil:
		err = s.sendSMS(ctx, *u.PhoneNumber, n)
	}
	if err != nil {
		s.log.ErrorContext(ctx, "authkit: account notice failed", "kind", n.kind, "user_id", u.ID, "error_code", noticeErrorCode(err))
	}
}

// notifyUser is notifyAccount for the account userID as it is now.
func (s *Engine) notifyUser(ctx context.Context, userID string, n note) {
	u, err := s.getUserByID(ctx, userID)
	if err != nil {
		s.log.ErrorContext(ctx, "authkit: account notice failed", "kind", n.kind, "user_id", userID, "error_code", noticeErrorCode(err))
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
				s.notifyContactChanged(userID, err)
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
		s.notifyContactChanged(userID, err)
	}
}

package engine

// Account notices tell an account of a change already committed. They are
// best-effort: a failed or refused send is logged, never the change's error.

import (
	"context"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
)

// accountNotice is what a notice says, apart from how a sender renders it.
type accountNotice struct {
	kind     iam.MessageKind
	signIn   *iam.SignInNotice
	deletion *iam.DeletionNotice
}

// notifyAccount sends n to u's email, else to its phone.
func (s *Engine) notifyAccount(ctx context.Context, u *db.User, n accountNotice) {
	if u == nil {
		return
	}
	language := s.messageLanguage(ctx, deref(u.PreferredLanguage))
	var err error
	switch {
	case u.Email != nil && s.email != nil:
		err = s.sendEmail(ctx, iam.EmailMessage{Kind: n.kind, To: *u.Email, Username: deref(u.Username), Language: language,
			SignIn: n.signIn, Deletion: n.deletion})
	case u.Email == nil && u.PhoneNumber != nil && s.sms != nil:
		err = s.sendSMS(ctx, iam.SMSMessage{Kind: n.kind, To: *u.PhoneNumber, UserID: u.ID, Language: language,
			SignIn: n.signIn, Deletion: n.deletion})
	}
	if err != nil {
		s.log.ErrorContext(ctx, "authkit: account notice failed", "kind", n.kind, "user_id", u.ID, "error", err)
	}
}

// notifyUser is notifyAccount for the account userID as it is now.
func (s *Engine) notifyUser(ctx context.Context, userID string, n accountNotice) {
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
		s.notifyAccount(ctx, u, accountNotice{kind: iam.MessageNewSignIn, signIn: &iam.SignInNotice{At: time.Now().UTC(), IP: in.IP, UserAgent: in.UserAgent}})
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
		language := s.messageLanguage(ctx, deref(u.PreferredLanguage))
		var err error
		switch {
		case c.Type == iam.EventUserEmailChanged && s.email != nil:
			err = s.sendEmail(ctx, iam.EmailMessage{Kind: iam.MessageContactChanged, To: c.Previous, Username: deref(u.Username), Language: language,
				ContactChange: &iam.ContactChange{Field: iam.ContactEmail, NewValue: c.Current}})
		case c.Type == iam.EventUserPhoneChanged && s.sms != nil:
			err = s.sendSMS(ctx, iam.SMSMessage{Kind: iam.MessageContactChanged, To: c.Previous, UserID: userID, Language: language,
				ContactChange: &iam.ContactChange{Field: iam.ContactPhone, NewValue: c.Current}})
		}
		s.notifyContactChanged(userID, err)
	}
}

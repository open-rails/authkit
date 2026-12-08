package authtest

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/helpers/message"
)

// Message is one captured email or SMS: Channel ("email" or "sms"), Kind, To
// (the address on that channel), UserID, Language, Code, Link and the Link's
// Token, Sensitive, and Sent, the message.Message itself.
type Message struct {
	Channel string `json:"channel"` // "email" or "sms"
	// Kind is the Category's AuthKit kind ("authkit.<kind>").
	Kind iam.MessageKind `json:"kind"`
	// To is the address or number on Channel.
	To       string `json:"to"`
	UserID   string `json:"user_id,omitempty"`
	Language string `json:"language"`
	Code     string `json:"code,omitempty"`
	Link     string `json:"link,omitempty"`
	// Token is the "token" parameter of Link's fragment (or query).
	Token     string    `json:"token,omitempty"`
	Sensitive bool      `json:"sensitive"`
	At        time.Time `json:"at"`
	// Sent is the message as the sender received it.
	Sent message.Message `json:"-"`
}

// Outbox captures every message AuthKit sends, in order, as the host's
// message.Sender would receive it, so a test can complete sign-up,
// verification, reset and sign-in flows. It is safe for concurrent use. The
// zero value is ready: New wires one; for a Client built another way, pass
// Email() and SMS() as Deps.Email and Deps.SMS. Its methods:
//
//   - Last(t, kind, to) Message: the newest message of kind to that address
//     or number ("" = anyone); the test fails when there is none.
//   - Messages(kind, to) []Message: all of them, oldest first ("" = any).
//   - Email(), SMS() message.Sender: the senders. Like a real one, each
//     refuses a message that fails message.Validate or has no address on its
//     channel.
//   - SetEmailHealth(err), SetSMSHealth(err): what the senders' CheckHealth
//     returns (nil, the default, is healthy), so a test can take a channel
//     down and bring it back.
//
// For example, out.Last(t, iam.MessageVerification, email).Code.
type Outbox struct {
	mu        sync.Mutex
	msgs      []Message
	emailDown error
	smsDown   error
}

// Email is o as Deps.Email: it delivers into o, and its CheckHealth returns
// what SetEmailHealth set.
func (o *Outbox) Email() message.Sender { return emailSender{o} }

// SMS is Email for Deps.SMS and SetSMSHealth.
func (o *Outbox) SMS() message.Sender { return smsSender{o} }

// outboxOf is the Outbox behind a sender Email or SMS returned, else nil.
func outboxOf(sender any) *Outbox {
	switch s := sender.(type) {
	case emailSender:
		return s.o
	case smsSender:
		return s.o
	}
	return nil
}

// SetEmailHealth sets what the email sender's CheckHealth returns; nil, the
// default, is healthy.
func (o *Outbox) SetEmailHealth(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.emailDown = err
}

// SetSMSHealth is SetEmailHealth for the SMS sender.
func (o *Outbox) SetSMSHealth(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.smsDown = err
}

type emailSender struct{ o *Outbox }

func (s emailSender) Send(_ context.Context, m message.Message) error {
	return s.o.add("email", m.To.Email, m)
}

func (s emailSender) CheckHealth(context.Context) error {
	s.o.mu.Lock()
	defer s.o.mu.Unlock()
	return s.o.emailDown
}

type smsSender struct{ o *Outbox }

func (s smsSender) Send(_ context.Context, m message.Message) error {
	return s.o.add("sms", m.To.Phone, m)
}

func (s smsSender) CheckHealth(context.Context) error {
	s.o.mu.Lock()
	defer s.o.mu.Unlock()
	return s.o.smsDown
}

// Messages returns the messages of kind sent to to, oldest first; an empty
// kind or to matches any.
func (o *Outbox) Messages(kind iam.MessageKind, to string) []Message {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := []Message{}
	for _, m := range o.msgs {
		if (kind == "" || m.Kind == kind) && (to == "" || strings.EqualFold(m.To, to)) {
			out = append(out, m)
		}
	}
	return out
}

// Last returns the newest message of kind sent to to (an empty to matches any
// recipient). The test fails when there is none.
func (o *Outbox) Last(t testing.TB, kind iam.MessageKind, to string) Message {
	t.Helper()
	msgs := o.Messages(kind, to)
	if len(msgs) == 0 {
		t.Fatalf("authtest: no %s message to %q", kind, to)
	}
	return msgs[len(msgs)-1]
}

// add records m as a real sender on channel would take it: valid, and
// addressed on that channel.
func (o *Outbox) add(channel, to string, m message.Message) error {
	if strings.TrimSpace(to) == "" {
		return message.ErrNoAddress
	}
	if err := m.Validate(); err != nil {
		return err
	}
	r := Message{Channel: channel, Kind: iam.MessageKind(strings.TrimPrefix(m.Category, "authkit.")), To: to, UserID: m.To.UserID,
		Language: m.Locale, Code: m.Code(), Sensitive: m.Sensitive, At: time.Now().UTC(), Sent: m}
	if m.Link != nil {
		r.Link = m.Link.URL
		r.Token = linkToken(m.Link.URL)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.msgs = append(o.msgs, r)
	return nil
}

func linkToken(link string) string {
	u, err := url.Parse(link)
	if link == "" || err != nil {
		return ""
	}
	if q, err := url.ParseQuery(u.Fragment); err == nil && q.Get("token") != "" {
		return q.Get("token")
	}
	return u.Query().Get("token")
}

package authtest

import "github.com/open-rails/authkit/internal/testoutbox"

// Outbox captures every message AuthKit sends, in order, as the host's
// message.Sender would receive it, so a test can complete sign-up,
// verification, reset and sign-in flows. New wires one; for a Client built
// another way, pass Email() and SMS() as Deps.Email and Deps.SMS. Its
// methods:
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
type Outbox = testoutbox.Outbox

// Message is one captured email or SMS: Channel ("email" or "sms"), Kind, To
// (the address on that channel), UserID, Language, Code, Link and the Link's
// Token, Sensitive, and Sent, the message.Message itself.
type Message = testoutbox.Message

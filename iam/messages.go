package iam

// MessageKind names what an email or text message AuthKit sends is for. The
// message.Message AuthKit hands Deps.Email or Deps.SMS has the kind's
// Category, and its facts in Fields under the keys docs/identity.md lists.
// Later versions add kinds.
type MessageKind string

// Category is the kind as a message.Message's Category: "authkit.<kind>".
func (k MessageKind) Category() string { return "authkit." + string(k) }

const (
	// MessageVerification proves a contact with a code and, for an address,
	// a link: a sign-up, a new or changed contact, a code sign-in, two-step
	// setup or a device key's enrollment.
	MessageVerification MessageKind = "verification"
	// MessageLoginCode is a second-factor or step-up sign-in code.
	MessageLoginCode MessageKind = "login_code"
	// MessagePasswordReset carries a reset link.
	MessagePasswordReset MessageKind = "password_reset"
	// MessageInvite invites an address to create an account (email only),
	// with a link.
	MessageInvite MessageKind = "invite"
	// MessageWelcome follows an account's creation through an identity
	// provider or a wallet (email only).
	MessageWelcome MessageKind = "welcome"
	// MessageContactChanged goes to the address or number an account just
	// replaced or removed, whoever changed it, naming any replacement.
	MessageContactChanged MessageKind = "contact_changed"
	// MessageDeviceKeyEnrolled tells an existing account that a device key can
	// now sign in as it (email only).
	MessageDeviceKeyEnrolled MessageKind = "device_key_enrolled"
	// MessageNewDeviceCode is the code a new device enters to sign in once
	// the account has had too many new devices today (ten a day). It tells
	// the owner someone is signing in, and to change the password if it was
	// not them.
	MessageNewDeviceCode MessageKind = "new_device_code"
	// MessageMFAReset tells an account that the system removed its passkeys,
	// second factors and device keys and signed it out everywhere (email only).
	MessageMFAReset MessageKind = "mfa_reset"
	// MessageAccountExists goes to an address or number that already has an
	// account when someone tries to register it or move another account onto
	// it, with a reset link; the attempt itself is answered as if the address
	// were free.
	MessageAccountExists MessageKind = "account_exists"

	// The account notices below go to the account's email, else its phone,
	// once the change is committed, and carry no code or link.

	// MessagePasswordChanged: the account's password was changed, reset or
	// set by the host.
	MessagePasswordChanged MessageKind = "password_changed"
	// MessageTwoFactorDisabled: the account's last second factor was removed.
	MessageTwoFactorDisabled MessageKind = "two_factor_disabled"
	// MessageNewSignIn: the account signed in from a browser it has not used
	// in 30 days.
	MessageNewSignIn MessageKind = "new_sign_in"
	// MessageDeletionRequested: the account was deleted and will be erased.
	MessageDeletionRequested MessageKind = "deletion_requested"
)

package engine

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/helpers/message"
)

// note is one message before it has words: what it is for and what it
// carries. A note with a code or a link is Sensitive: every link AuthKit
// sends grants access. Its facts also go into the message's Fields under
// stable keys (docs/identity.md), for a host that renders its own words.
type note struct {
	kind     iam.MessageKind
	purpose  purpose
	userID   string
	username string
	lang     string
	code     string
	link     string
	// expires is when the code or link stops working.
	expires time.Time
	// contact and newAddress are a contact_changed notice's, newAddress
	// empty for a removal; the old address is the one it goes to.
	contact    contactField
	newAddress string
	// at is the instant a notice names: a device key's enrollment, a
	// sign-in or an erasure.
	at time.Time
	// device is a device_key_enrolled notice's key label.
	device string
	// ip and userAgent are a new_sign_in notice's browser.
	ip, userAgent string
	// restores is a deletion_requested notice's: signing in before the
	// erasure restores the account.
	restores bool
}

// purpose is what a MessageVerification proves the contact for: its
// "purpose" field.
type purpose string

const (
	purposeSignup              purpose = "signup"
	purposeContactVerify       purpose = "contact_verify"
	purposeContactChange       purpose = "contact_change"
	purposePasswordlessLogin   purpose = "passwordless_login"
	purposeTwoFactorSetup      purpose = "two_factor_setup"
	purposeDeviceKeyEnrollment purpose = "device_key_enrollment"
)

// contactField is a contact_changed notice's "contact" field.
type contactField string

const (
	contactEmail contactField = "email"
	contactPhone contactField = "phone"
)

// appName is what the words call the site: FrontendURL's host, as on
// passkeys and authenticator apps.
func (s *Engine) appName() string { return config.TOTPIssuer(s.cfg.FrontendURL) }

// message is the message.Message the host's sender gets: n's words in its
// language, to the one address or number given, with n's facts as fields.
func (s *Engine) message(n note, to message.Recipient) (message.Message, error) {
	c, lang := english, "en"
	if n.lang == "es" {
		c, lang = spanish, "es"
	}
	w, err := c.words(n, to.Phone != "")
	if err != nil {
		return message.Message{}, err
	}
	from := ""
	if n.ip != "" {
		from = " (" + n.ip + ")"
	}
	fill := strings.NewReplacer("{app}", s.appName(), "{value}", n.newAddress, "{device}", w.device,
		"{date}", n.at.UTC().Format("2006-01-02 15:04 UTC"), "{field}", w.field, "{code}", n.code,
		"{agent}", n.userAgent, "{ip}", n.ip, "{from}", from).Replace
	to.UserID = n.userID
	m := message.Message{To: to, Category: n.kind.Category(), Title: fill(w.title), Body: fill(w.body), Locale: lang,
		Sensitive: n.code != "" || n.link != ""}
	if n.code != "" {
		m.Fields = append(m.Fields, message.Field{Key: "code", Label: c.code, Value: n.code, Type: message.FieldCode})
	}
	if n.link != "" {
		m.Link = &message.Link{Label: fill(w.button), URL: n.link}
	}
	data := func(key, value string) {
		if value != "" {
			m.Fields = append(m.Fields, message.Field{Key: key, Value: value, Type: message.FieldData})
		}
	}
	data("purpose", string(n.purpose))
	if !n.expires.IsZero() {
		data("expires_at", n.expires.UTC().Format(time.RFC3339))
	}
	data("username", n.username)
	switch n.kind {
	case iam.MessageContactChanged:
		data("contact", string(n.contact))
		data("old_address", to.Email+to.Phone)
		data("new_address", n.newAddress)
	case iam.MessageDeviceKeyEnrolled:
		data("device_label", strings.TrimSpace(n.device))
		data("enrolled_at", n.at.UTC().Format(time.RFC3339))
	case iam.MessageNewSignIn:
		data("signed_in_at", n.at.UTC().Format(time.RFC3339))
		data("ip", n.ip)
		data("user_agent", n.userAgent)
	case iam.MessageDeletionRequested:
		data("purge_at", n.at.UTC().Format(time.RFC3339))
		data("sign_in_restores", strconv.FormatBool(n.restores))
	}
	return m, nil
}

// words is one message's wording before its values are filled in.
type words struct{ title, body, button, field, device string }

// wording is the built-in wording in one language. {app}, {field}, {value},
// {device}, {date} and {code} are filled in.
type wording struct {
	verify, change, twoFactor, login, reset, invite, exists, enroll action

	deviceTitle, deviceIntro, deviceWarning   string
	ignore                                    string
	welcomeTitle, welcomeBody                 string
	changedTitle, changedBody, email, phone   string
	enrolledTitle, enrolledBody, newDevice    string
	mfaResetTitle, mfaResetBody               string
	existsNote, codeHelp, linkHelp, code      string
	securityNote                              string
	smsVerify, smsChange, smsLogin, smsDevice string
	smsReset, smsExists, smsChanged           string

	removedBody                              string
	passwordTitle, passwordBody              string
	twoFactorOffTitle, twoFactorOffBody      string
	signInTitle, signInBody, signInNote      string
	signInBrowser, signInIP                  string
	deletedTitle, deletedSelf, deletedBy     string
	smsRemoved, smsPassword, smsTwoFactorOff string
	smsSignIn, smsDeletedSelf, smsDeletedBy  string
}

// action is a message asking for one step: its title, the line saying what
// it is for, and its link's label.
type action struct{ title, intro, button string }

// words picks c's wording for n: the short form for a text message.
func (c wording) words(n note, sms bool) (words, error) {
	field := c.email
	if n.contact == contactPhone {
		field = c.phone
	}
	w := words{field: field, device: strings.TrimSpace(n.device)}
	if w.device == "" {
		w.device = c.newDevice
	}
	var a action
	var closing string
	switch n.kind {
	case iam.MessageVerification:
		a, closing = c.verify, c.ignore
		switch n.purpose {
		case purposeContactChange:
			a = c.change
		case purposeTwoFactorSetup:
			a = c.twoFactor
		case purposePasswordlessLogin:
			a = c.login
		case purposeDeviceKeyEnrollment:
			a = c.enroll
		}
		if sms {
			a.intro = c.smsVerify
			if n.purpose == purposeContactChange {
				a.intro = c.smsChange
			}
		}
	case iam.MessageLoginCode:
		a, closing = action{title: c.login.title, intro: c.login.intro}, c.ignore
		if sms {
			a.intro = c.smsLogin
		}
	case iam.MessageNewDeviceCode:
		a, closing = action{title: c.deviceTitle, intro: c.deviceIntro}, c.deviceWarning
		if sms {
			a.intro = c.smsDevice
		}
	case iam.MessagePasswordReset:
		a, closing = c.reset, c.ignore
		a.intro += " " + c.linkHelp
		if sms {
			a.intro = c.smsReset
		}
	case iam.MessageInvite:
		a = c.invite
	case iam.MessageAccountExists:
		a, closing = c.exists, c.existsNote
		if sms {
			a.intro = c.smsExists
		}
	case iam.MessageWelcome:
		a = action{title: c.welcomeTitle, intro: c.welcomeBody}
	case iam.MessageContactChanged:
		a, closing = action{title: c.changedTitle, intro: c.changedBody}, c.securityNote
		if n.newAddress == "" {
			a.intro = c.removedBody
		}
		if sms {
			a.intro = c.smsChanged
			if n.newAddress == "" {
				a.intro = c.smsRemoved
			}
		}
	case iam.MessagePasswordChanged:
		a, closing = action{title: c.passwordTitle, intro: c.passwordBody}, c.securityNote
		if sms {
			a.intro = c.smsPassword
		}
	case iam.MessageTwoFactorDisabled:
		a, closing = action{title: c.twoFactorOffTitle, intro: c.twoFactorOffBody}, c.securityNote
		if sms {
			a.intro = c.smsTwoFactorOff
		}
	case iam.MessageNewSignIn:
		a, closing = action{title: c.signInTitle, intro: c.signInBody}, c.signInNote
		if n.userAgent != "" {
			a.intro += " " + c.signInBrowser
		}
		if n.ip != "" {
			a.intro += " " + c.signInIP
		}
		if sms {
			a.intro = c.smsSignIn
		}
	case iam.MessageDeletionRequested:
		a = action{title: c.deletedTitle, intro: c.deletedBy}
		if n.restores {
			a.intro = c.deletedSelf
		}
		if sms {
			a.intro = c.smsDeletedBy
			if n.restores {
				a.intro = c.smsDeletedSelf
			}
		}
	case iam.MessageDeviceKeyEnrolled:
		a, closing = action{title: c.enrolledTitle, intro: c.enrolledBody}, c.securityNote
	case iam.MessageMFAReset:
		a = action{title: c.mfaResetTitle, intro: c.mfaResetBody}
	default:
		return words{}, fmt.Errorf("authkit: no words for message kind %q", n.kind)
	}
	w.title, w.body, w.button = a.title, a.intro, a.button
	if sms {
		// A text is its one line; the sender adds the link and the code's
		// origin.
		return w, nil
	}
	if n.code != "" {
		w.body += " " + c.codeHelp
	}
	if closing != "" {
		w.body += "\n\n" + closing
	}
	return w, nil
}

var english = wording{
	enroll:    action{"Approve a sign-in device for {app}", "Use this code to approve a device that will be able to sign in to your {app} account. Only continue if you are setting up this device.", "Approve device"},
	verify:    action{"Verify your {app} account", "Use this code to confirm your email address for {app}.", "Verify email"},
	change:    action{"Confirm your new {app} email address", "Use this code to make this the email address of your {app} account.", "Confirm email"},
	twoFactor: action{"Your {app} verification code", "Use this code to turn on two-step verification for your {app} account.", "Verify"},
	login:     action{"Your {app} login code", "Use this code to sign in to {app}.", "Sign in"},
	reset:     action{"Reset your {app} password", "Use this link to reset your {app} password.", "Reset password"},
	invite:    action{"You're invited to {app}", "You've been invited to join {app}. Follow the link to create your account.", "Create account"},
	exists:    action{"Someone tried to use your {app} email address", "Someone just tried to use this email address for another {app} account. It already belongs to your account, so nothing was changed. If it was you, sign in with this address, or choose a new password with this link.", "Reset password"},

	deviceTitle:   "New device signing in to your {app} account",
	deviceIntro:   "Someone is signing in to your {app} account from a new device. If it's you, enter this code.",
	deviceWarning: "If it isn't you, don't share the code, and change your password: whoever is trying knows it.",
	ignore:        "If you didn't request this, you can ignore this message.",
	welcomeTitle:  "Welcome to {app}",
	welcomeBody:   "Your {app} account is ready.",
	changedTitle:  "Your {app} {field} was changed",
	changedBody:   "The {field} on your {app} account was changed to {value}.",
	email:         "email address",
	phone:         "phone number",
	enrolledTitle: "A new device can sign in to your {app} account",
	enrolledBody:  "{device} was enrolled on your {app} account on {date} and can now sign in as you.",
	newDevice:     "A new device",
	mfaResetTitle: "Two-step verification on your {app} account was reset",
	mfaResetBody:  "An administrator removed the passkeys, second factors, backup codes and device keys of your {app} account and signed it out everywhere. Set up two-step verification again when you next sign in. If you did not ask for this, contact support now.",
	existsNote:    "If it wasn't you, you can ignore this message. Your account is unchanged.",
	codeHelp:      "Enter it on the page where you requested it. If it no longer works, request a new code. Never share this code.",
	linkHelp:      "If this link no longer works, request a new one.",
	code:          "Code",
	securityNote:  "If this was you, no further action is needed. If you do not recognize this change, open {app} directly to review your account security and contact support.",

	smsVerify:  "{app} verification code: {code}",
	smsChange:  "{app} change confirmation code: {code}",
	smsLogin:   "{app} login code: {code}",
	smsDevice:  "{app} new device code: {code}. If this isn't you, change your password.",
	smsReset:   "Reset your {app} password:",
	smsExists:  "{app}: someone tried to use this number for another account. It already belongs to yours. Sign in, or reset your password:",
	smsChanged: "{app}: the {field} on your account was changed to {value}. If this was not you, secure your account now.",

	removedBody:       "The {field} on your {app} account was removed.",
	passwordTitle:     "Your {app} password was changed",
	passwordBody:      "The password of your {app} account was changed.",
	twoFactorOffTitle: "Two-step verification is off for your {app} account",
	twoFactorOffBody:  "Your {app} account no longer asks for a second step when you sign in.",
	signInTitle:       "New sign-in to your {app} account",
	signInBody:        "Your {app} account was signed in to from a new browser on {date}.",
	signInBrowser:     "Browser: {agent}.",
	signInIP:          "IP address: {ip}.",
	signInNote:        "If this was you, no further action is needed. If it wasn't, open {app} directly, change your password and sign out of your other sessions.",
	deletedTitle:      "Your {app} account was deleted",
	deletedSelf:       "Your {app} account was deleted and will be erased for good on {date}. To keep it, sign in before then.",
	deletedBy:         "Your {app} account was deleted and will be erased for good on {date}. If you think this is a mistake, contact support before then.",
	smsRemoved:        "{app}: the {field} on your account was removed. If this was not you, secure your account now.",
	smsPassword:       "{app}: your password was changed. If this was not you, secure your account now.",
	smsTwoFactorOff:   "{app}: two-step verification is off for your account. If this was not you, secure your account now.",
	smsSignIn:         "{app}: new sign-in to your account on {date}{from}. If this was not you, change your password now.",
	smsDeletedSelf:    "{app}: your account was deleted and will be erased on {date}. Sign in before then to keep it.",
	smsDeletedBy:      "{app}: your account was deleted and will be erased on {date}. If this is a mistake, contact support before then.",
}

var spanish = wording{
	enroll:    action{"Autoriza un dispositivo de acceso para {app}", "Usa este código para autorizar un dispositivo que podrá iniciar sesión en tu cuenta de {app}. Continúa solo si estás configurando este dispositivo.", "Autorizar dispositivo"},
	verify:    action{"Verifica tu cuenta de {app}", "Usa este código para confirmar tu correo electrónico en {app}.", "Verificar correo"},
	change:    action{"Confirma tu nuevo correo de {app}", "Usa este código para que esta sea la dirección de correo de tu cuenta de {app}.", "Confirmar correo"},
	twoFactor: action{"Tu código de verificación de {app}", "Usa este código para activar la verificación en dos pasos de tu cuenta de {app}.", "Verificar"},
	login:     action{"Tu código de inicio de sesión de {app}", "Usa este código para iniciar sesión en {app}.", "Iniciar sesión"},
	reset:     action{"Restablece tu contraseña de {app}", "Usa este enlace para restablecer tu contraseña de {app}.", "Restablecer contraseña"},
	invite:    action{"Te han invitado a {app}", "Te han invitado a unirte a {app}. Sigue el enlace para crear tu cuenta.", "Crear cuenta"},
	exists:    action{"Alguien intentó usar tu correo de {app}", "Alguien acaba de intentar usar este correo electrónico para otra cuenta de {app}. Ya pertenece a tu cuenta, así que no se cambió nada. Si fuiste tú, inicia sesión con este correo o elige una nueva contraseña con este enlace.", "Restablecer contraseña"},

	deviceTitle:   "Nuevo dispositivo en tu cuenta de {app}",
	deviceIntro:   "Alguien está iniciando sesión en tu cuenta de {app} desde un dispositivo nuevo. Si eres tú, introduce este código.",
	deviceWarning: "Si no eres tú, no compartas el código y cambia tu contraseña: quien lo intenta la conoce.",
	ignore:        "Si no lo has solicitado, puedes ignorar este mensaje.",
	welcomeTitle:  "Bienvenido a {app}",
	welcomeBody:   "Tu cuenta de {app} está lista.",
	changedTitle:  "Se cambió el {field} de tu cuenta de {app}",
	changedBody:   "El {field} de tu cuenta de {app} se cambió a {value}.",
	email:         "correo electrónico",
	phone:         "teléfono",
	enrolledTitle: "Un nuevo dispositivo puede iniciar sesión en tu cuenta de {app}",
	enrolledBody:  "{device} se registró en tu cuenta de {app} el {date} y ya puede iniciar sesión como tú.",
	newDevice:     "Un dispositivo nuevo",
	mfaResetTitle: "Se restableció la verificación en dos pasos de tu cuenta de {app}",
	mfaResetBody:  "Un administrador eliminó las llaves de acceso, los segundos factores, los códigos de respaldo y las llaves de dispositivo de tu cuenta de {app} y cerró todas sus sesiones. Vuelve a configurar la verificación en dos pasos la próxima vez que inicies sesión. Si no lo pediste, contacta con soporte ahora.",
	existsNote:    "Si no fuiste tú, puedes ignorar este mensaje. Tu cuenta no ha cambiado.",
	codeHelp:      "Introdúcelo en la página donde lo solicitaste. Si ya no funciona, solicita uno nuevo. No compartas este código.",
	linkHelp:      "Si este enlace ya no funciona, solicita otro.",
	code:          "Código",
	securityNote:  "Si has realizado este cambio, no necesitas hacer nada más. Si no lo reconoces, abre {app} directamente para revisar la seguridad de tu cuenta y contacta con soporte.",

	// Texts stay in the GSM-7 alphabet: no accents.
	smsVerify:  "{app} codigo de verificacion: {code}",
	smsChange:  "{app} codigo de confirmacion: {code}",
	smsLogin:   "{app} codigo de inicio: {code}",
	smsDevice:  "{app} codigo de nuevo dispositivo: {code}. Si no eres tu, cambia tu contrasena.",
	smsReset:   "Restablece tu contrasena de {app}:",
	smsExists:  "{app}: alguien intento usar este numero para otra cuenta. Ya es de tu cuenta. Inicia sesion o restablece tu contrasena:",
	smsChanged: "{app}: el {field} de tu cuenta se cambio a {value}. Si no fuiste tu, protege tu cuenta ahora.",

	removedBody:       "Se eliminó el {field} de tu cuenta de {app}.",
	passwordTitle:     "Se cambió tu contraseña de {app}",
	passwordBody:      "Se cambió la contraseña de tu cuenta de {app}.",
	twoFactorOffTitle: "La verificación en dos pasos está desactivada en tu cuenta de {app}",
	twoFactorOffBody:  "Tu cuenta de {app} ya no pide un segundo paso al iniciar sesión.",
	signInTitle:       "Nuevo inicio de sesión en tu cuenta de {app}",
	signInBody:        "Se inició sesión en tu cuenta de {app} desde un navegador nuevo el {date}.",
	signInBrowser:     "Navegador: {agent}.",
	signInIP:          "Dirección IP: {ip}.",
	signInNote:        "Si fuiste tú, no necesitas hacer nada más. Si no, abre {app} directamente, cambia tu contraseña y cierra tus otras sesiones.",
	deletedTitle:      "Se eliminó tu cuenta de {app}",
	deletedSelf:       "Tu cuenta de {app} se eliminó y se borrará definitivamente el {date}. Para conservarla, inicia sesión antes de esa fecha.",
	deletedBy:         "Tu cuenta de {app} se eliminó y se borrará definitivamente el {date}. Si crees que es un error, contacta con soporte antes de esa fecha.",
	smsRemoved:        "{app}: se elimino el {field} de tu cuenta. Si no fuiste tu, protege tu cuenta ahora.",
	smsPassword:       "{app}: se cambio la contrasena de tu cuenta. Si no fuiste tu, protege tu cuenta ahora.",
	smsTwoFactorOff:   "{app}: la verificacion en dos pasos esta desactivada en tu cuenta. Si no fuiste tu, protege tu cuenta ahora.",
	smsSignIn:         "{app}: nuevo inicio de sesion en tu cuenta el {date}{from}. Si no fuiste tu, cambia tu contrasena ahora.",
	smsDeletedSelf:    "{app}: tu cuenta se elimino y se borrara el {date}. Inicia sesion antes para conservarla.",
	smsDeletedBy:      "{app}: tu cuenta se elimino y se borrara el {date}. Si es un error, contacta con soporte antes.",
}

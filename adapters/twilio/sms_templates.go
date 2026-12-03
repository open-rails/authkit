package twilio

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/open-rails/authkit/iam"
)

// smsTemplate is the built-in body for msg.Kind; a code message ends with
// its origin-bound line (msg.OriginBoundLine).
func smsTemplate(app string, msg iam.SMSMessage) (string, error) {
	body, err := smsBody(app, msg)
	if err != nil {
		return "", err
	}
	if line := msg.OriginBoundLine(); line != "" {
		body += "\n\n" + line
	}
	return body, nil
}

func smsBody(app string, msg iam.SMSMessage) (string, error) {
	es := msg.Language == "es"
	switch msg.Kind {
	case iam.MessageVerification:
		change := msg.Purpose == iam.PurposeContactChange
		parts := make([]string, 0, 2)
		if code := strings.TrimSpace(msg.Code); code != "" {
			switch {
			case es && change:
				parts = append(parts, fmt.Sprintf("%s codigo de confirmacion: %s", app, code))
			case es:
				parts = append(parts, fmt.Sprintf("%s codigo de verificacion: %s", app, code))
			case change:
				parts = append(parts, fmt.Sprintf("%s change confirmation code: %s", app, code))
			default:
				parts = append(parts, fmt.Sprintf("%s verification code: %s", app, code))
			}
		}
		if link := strings.TrimSpace(msg.Link); link != "" {
			if es {
				parts = append(parts, "Verificar: "+link)
			} else {
				parts = append(parts, "Verify: "+link)
			}
		}
		return strings.Join(parts, "\n"), nil
	case iam.MessageLoginCode:
		if es {
			return fmt.Sprintf("%s codigo de inicio: %s", app, strings.TrimSpace(msg.Code)), nil
		}
		return fmt.Sprintf("%s login code: %s", app, strings.TrimSpace(msg.Code)), nil
	case iam.MessageNewDeviceCode:
		if es {
			return fmt.Sprintf("%s codigo de nuevo dispositivo: %s. Si no eres tu, cambia tu contrasena.", app, strings.TrimSpace(msg.Code)), nil
		}
		return fmt.Sprintf("%s new device code: %s. If this isn't you, change your password.", app, strings.TrimSpace(msg.Code)), nil
	case iam.MessagePasswordReset:
		if es {
			return fmt.Sprintf("%s restablecer contrasena: %s", app, strings.TrimSpace(msg.Link)), nil
		}
		return fmt.Sprintf("%s password reset: %s", app, strings.TrimSpace(msg.Link)), nil
	case iam.MessageAccountExists:
		if es {
			return fmt.Sprintf("%s: alguien intento usar este numero para otra cuenta. Ya es de tu cuenta. Inicia sesion o restablece tu contrasena: %s", app, strings.TrimSpace(msg.Link)), nil
		}
		return fmt.Sprintf("%s: someone tried to use this number for another account. It already belongs to yours. Sign in, or reset your password: %s", app, strings.TrimSpace(msg.Link)), nil
	case iam.MessageContactChanged:
		ch := msg.ContactChange
		if ch == nil {
			return "", errors.New("contact_changed SMS needs a ContactChange")
		}
		field := "correo"
		if ch.Field == iam.ContactPhone {
			field = "telefono"
		}
		switch {
		case es && ch.NewValue == "":
			return fmt.Sprintf("%s: se elimino el %s de tu cuenta. Si no fuiste tu, protege tu cuenta ahora.", app, field), nil
		case es:
			return fmt.Sprintf("%s: el %s de tu cuenta se cambio a %s. Si no fuiste tu, protege tu cuenta ahora.", app, field, ch.NewValue), nil
		case ch.NewValue == "":
			return fmt.Sprintf("%s: the %s on your account was removed. If this was not you, secure your account now.", app, ch.Field), nil
		}
		return fmt.Sprintf("%s: the %s on your account was changed to %s. If this was not you, secure your account now.", app, ch.Field, ch.NewValue), nil
	case iam.MessagePasswordChanged:
		if es {
			return fmt.Sprintf("%s: se cambio la contrasena de tu cuenta. Si no fuiste tu, protege tu cuenta ahora.", app), nil
		}
		return fmt.Sprintf("%s: your password was changed. If this was not you, secure your account now.", app), nil
	case iam.MessageTwoFactorDisabled:
		if es {
			return fmt.Sprintf("%s: la verificacion en dos pasos esta desactivada en tu cuenta. Si no fuiste tu, protege tu cuenta ahora.", app), nil
		}
		return fmt.Sprintf("%s: two-step verification is off for your account. If this was not you, secure your account now.", app), nil
	case iam.MessageNewSignIn:
		in := msg.SignIn
		if in == nil {
			return "", errors.New("new_sign_in SMS needs a SignIn")
		}
		when, from := noticeDate(in.At), ""
		if ip := strings.TrimSpace(in.IP); ip != "" {
			from = " (" + ip + ")"
		}
		if es {
			return fmt.Sprintf("%s: nuevo inicio de sesion en tu cuenta el %s%s. Si no fuiste tu, cambia tu contrasena ahora.", app, when, from), nil
		}
		return fmt.Sprintf("%s: new sign-in to your account on %s%s. If this was not you, change your password now.", app, when, from), nil
	case iam.MessageDeletionRequested:
		d := msg.Deletion
		if d == nil {
			return "", errors.New("deletion_requested SMS needs a Deletion")
		}
		switch {
		case es && d.SignInRestores:
			return fmt.Sprintf("%s: tu cuenta se elimino y se borrara el %s. Inicia sesion antes para conservarla.", app, noticeDate(d.PurgeAt)), nil
		case es:
			return fmt.Sprintf("%s: tu cuenta se elimino y se borrara el %s. Si es un error, contacta con soporte antes.", app, noticeDate(d.PurgeAt)), nil
		case d.SignInRestores:
			return fmt.Sprintf("%s: your account was deleted and will be erased on %s. Sign in before then to keep it.", app, noticeDate(d.PurgeAt)), nil
		}
		return fmt.Sprintf("%s: your account was deleted and will be erased on %s. If this is a mistake, contact support before then.", app, noticeDate(d.PurgeAt)), nil
	}
	return "", fmt.Errorf("twilio SMS: no built-in template for message kind %q", msg.Kind)
}

// noticeDate is how a notice names an instant.
func noticeDate(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

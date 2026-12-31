import {
  ArrowLeft01Icon,
  Mail01Icon,
  MailSend01Icon,
  ResetPasswordIcon,
} from "@hugeicons/core-free-icons"
import { HugeiconsIcon } from "@hugeicons/react"
import { useState } from "react"

import { useMessages } from "#authui/i18n/context"
import { usePasswordReset } from "#authui/react/account"
import { useCapabilities } from "#authui/react/context"
import { AuthUiRoot } from "#authui/scope"
import { Button } from "#authui/ui/button"
import { identifierKind, normalizeIdentifier } from "./identifier.ts"
import { FormAlert, StepHeader, SubmitButton, TextField } from "./parts.tsx"

export type ForgotPasswordFormProps = {
  initialIdentifier?: string
  defaultPhoneCountry?: string
  // Shows a "Back to sign in" control when given.
  onBack?: () => void
  className?: string
}

export function ForgotPasswordForm({
  initialIdentifier = "",
  defaultPhoneCountry,
  onBack,
  className,
}: ForgotPasswordFormProps) {
  const { t, error: describe } = useMessages()
  const reset = usePasswordReset()
  // The sign-in form hands over what was typed there, often a username.
  const [identifier, setIdentifier] = useState(
    identifierKind(initialIdentifier) === "other" ? "" : initialIdentifier
  )
  const [refused, setRefused] = useState(false)
  const sms = useCapabilities().capabilities?.channels.sms !== false

  const back = onBack && (
    <Button type="button" variant="ghost" className="w-full" onClick={onBack}>
      <HugeiconsIcon icon={ArrowLeft01Icon} strokeWidth={2} />
      {t("resetPassword.backToSignIn")}
    </Button>
  )

  if (reset.state.step === "sent") {
    const phone = identifierKind(reset.state.identifier) === "phone"
    return (
      <AuthUiRoot className={className}>
        <div className="flex flex-col gap-5" role="status">
          <StepHeader
            icon={MailSend01Icon}
            title={
              phone
                ? t("resetPassword.smsSentTitle")
                : t("resetPassword.emailSentTitle")
            }
            description={
              phone
                ? t("resetPassword.smsSentDescription")
                : t("resetPassword.emailSentDescription")
            }
          />
          {back}
        </div>
      </AuthUiRoot>
    )
  }

  return (
    <AuthUiRoot className={className}>
      <form
        className="flex flex-col gap-5"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          const kind = identifierKind(identifier)
          const usable = kind === "email" || (sms && kind === "phone")
          setRefused(!usable)
          if (!usable) return
          void reset.request(
            normalizeIdentifier(identifier, defaultPhoneCountry)
          )
        }}
      >
        <StepHeader
          icon={ResetPasswordIcon}
          title={t("resetPassword.requestTitle")}
          description={
            sms
              ? t("resetPassword.requestDescription")
              : t("resetPassword.requestEmailDescription")
          }
        />
        {reset.error && <FormAlert>{describe(reset.error)}</FormAlert>}
        <TextField
          label={sms ? t("fields.emailOrPhone") : t("fields.email")}
          icon={Mail01Icon}
          name="identifier"
          type="text"
          inputMode="email"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          autoFocus
          placeholder={t("fields.emailPlaceholder")}
          value={identifier}
          error={
            refused
              ? sms
                ? t("resetPassword.emailOrPhoneOnly")
                : t("resetPassword.emailOnly")
              : null
          }
          onChange={(e) => {
            setIdentifier(e.target.value)
            setRefused(false)
          }}
        />
        <SubmitButton busy={reset.busy}>
          {reset.busy ? t("common.sending") : t("resetPassword.sendLink")}
        </SubmitButton>
        {back}
      </form>
    </AuthUiRoot>
  )
}

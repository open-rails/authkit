import {
  Cancel01Icon,
  CheckmarkCircle02Icon,
  Key02Icon,
  Mail01Icon,
  MailSend01Icon,
  SparklesIcon,
  Tick02Icon,
  UserIcon,
} from "@hugeicons/core-free-icons"
import { HugeiconsIcon } from "@hugeicons/react"
import { useEffect, useState, type ReactNode } from "react"

import type { Availability, AvailabilityField } from "#authui/client/types"
import { validateUsername } from "#authui/client/username"
import { useMessages } from "#authui/i18n/context"
import { useCapabilities } from "#authui/react/context"
import { useRegistration } from "#authui/react/registration"
import { useLogin } from "#authui/react/useLogin"
import { useRegister, type RegisterInput } from "#authui/react/useRegister"
import type { PendingSignIn } from "#authui/client/authResult"
import { AuthUiRoot } from "#authui/scope"
import { Button } from "#authui/ui/button"
import { InputGroupButton } from "#authui/ui/input-group"
import { Spinner } from "#authui/ui/spinner"
import { Captcha } from "./Captcha.tsx"
import { useCooldown } from "./cooldown.ts"
import { useSignedIn, type SignInHostProps } from "./host.ts"
import { usePasswordPolicy } from "./password.ts"
import { identifierKind, normalizeIdentifier } from "./identifier.ts"
import type { LoginController, RegisterController } from "./labels.ts"
import { LoginSteps } from "./LoginSteps.tsx"
import {
  CodeField,
  FormAlert,
  PasswordField,
  StepHeader,
  SubmitButton,
  TextButton,
  TextField,
} from "./parts.tsx"
import { AgreementCheck } from "./NetworkSteps.tsx"
import { ProviderButtons } from "./ProviderButtons.tsx"

const IDENTIFIER_CODES = new Set([
  "email_in_use",
  "phone_in_use",
  "invalid_identifier",
  "invalid_email",
  "invalid_phone_number",
  "phone_number_must_be_e164",
  "email_unavailable",
  "sms_unavailable",
])
const PASSWORD_CODES = new Set([
  "password_too_short",
  "password_too_long",
  "password_too_common",
  "password_contains_identifier",
  "password_compromised",
  "invalid_password",
])
const fieldOf = (code: string) =>
  IDENTIFIER_CODES.has(code)
    ? "identifier"
    : code.startsWith("username_")
      ? "username"
      : PASSWORD_CODES.has(code)
        ? "password"
        : null

export type RegisterFormProps = SignInHostProps & {
  // A useRegister() owned by a parent; its onSignedIn is then the parent's.
  controller?: RegisterController
  // Registration signed in but AuthKit wants another step (e.g. forced 2FA).
  // Default: this form runs the login steps itself.
  onContinuation?: (continuation: PendingSignIn) => void
  // Shared with a sibling LoginForm so provider/wallet sign-up continue there.
  loginController?: LoginController
  // Offered when registration finished without a session.
  onSignIn?: () => void
  hideProviders?: boolean
  legal?: ReactNode
  className?: string
}

export function RegisterForm(props: RegisterFormProps) {
  const signedIn = useSignedIn(props)
  const own = useRegister({
    onSignedIn: signedIn,
    inviteCode: props.inviteCode,
  })
  const register = props.controller ?? own
  const ownLogin = useLogin({ onSignedIn: signedIn })
  const login = props.loginController ?? ownLogin
  const { state, reset } = register
  const { onContinuation } = props
  const resume = login.resume
  const registration = useRegistration(props.inviteCode)
  const { error: describe } = useMessages()

  useEffect(() => {
    if (state.step !== "continuation") return
    ;(onContinuation ?? resume)(state.continuation)
    reset()
  }, [state, onContinuation, resume, reset])

  let body: ReactNode
  if (!onContinuation && login.state.step !== "credentials") {
    body = (
      <LoginSteps
        controller={login}
        defaultPhoneCountry={props.defaultPhoneCountry}
      />
    )
  } else if (state.step === "verify") {
    body = <VerifyRegistration register={register} />
  } else if (state.step === "done" && !state.signedIn) {
    body = <Registered onSignIn={props.onSignIn} />
  } else if (registration.mode !== null && !registration.available) {
    // Placed by the host, but AuthKit is not taking sign-ups right now.
    body = <FormAlert>{describe("registration_disabled")}</FormAlert>
  } else {
    body = <RegisterFields {...props} register={register} login={login} />
  }
  return (
    <AuthUiRoot className={props.className}>
      {body}
      <Captcha />
    </AuthUiRoot>
  )
}

type Check = { key: string; out: Availability | null }
type Status = "checking" | "available" | { code: string } | null

// Only the username is checked as you type: the server never says whether an
// email or phone number has an account.
function useAvailability(register: RegisterController, username: string) {
  const query: { username?: string } = {}
  if (username.trim()) query.username = username.trim()
  const key = JSON.stringify(query)
  const [check, setCheck] = useState<Check | null>(null)
  const { checkAvailability } = register

  useEffect(() => {
    if (key === "{}") return
    let cancelled = false
    const timer = setTimeout(async () => {
      const out = await checkAvailability(JSON.parse(key))
      if (!cancelled) setCheck({ key, out })
    }, 400)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [key, checkAvailability])

  const settled = check?.key === key
  const current = settled ? check.out : null
  const status = (
    asked: boolean,
    field: AvailabilityField | null | undefined,
    fallback: string
  ): Status => {
    if (!asked) return null
    if (!settled) return "checking"
    if (!current) return null
    if (!field || field.available) return "available"
    return { code: field.error || fallback }
  }
  return {
    username: status(!!query.username, current?.username, "username_in_use"),
  }
}

function StatusIcon({ status }: { status: Status }) {
  if (!status) return null
  if (status === "checking")
    return <Spinner className="text-muted-foreground" />
  if (status === "available")
    return (
      <HugeiconsIcon
        icon={Tick02Icon}
        strokeWidth={2}
        className="text-success"
        aria-hidden="true"
      />
    )
  return (
    <HugeiconsIcon
      icon={Cancel01Icon}
      strokeWidth={2}
      className="text-destructive"
      aria-hidden="true"
    />
  )
}

function generatePassword(minLength?: number): string {
  const sets = [
    "abcdefghijkmnopqrstuvwxyz",
    "ABCDEFGHJKLMNPQRSTUVWXYZ",
    "23456789",
    "!@#$%^&*-_",
  ]
  const target = Math.max(16, minLength ?? 16)
  const all = sets.join("")
  const rand = (n: number) => crypto.getRandomValues(new Uint32Array(1))[0] % n
  const chars = sets.map((s) => s[rand(s.length)])
  while (chars.length < target) chars.push(all[rand(all.length)])
  for (let i = chars.length - 1; i > 0; i--) {
    const j = rand(i + 1)
    ;[chars[i], chars[j]] = [chars[j], chars[i]]
  }
  return chars.join("")
}

function RegisterFields({
  register,
  login,
  hideProviders,
  legal,
  defaultPhoneCountry,
  providers,
  renderSolana,
  returnTo,
  inviteCode,
}: RegisterFormProps & {
  register: RegisterController
  login: LoginController
}) {
  const { t, error: describe } = useMessages()
  const { capabilities } = useCapabilities()
  const passwordPolicy = usePasswordPolicy()
  const usernamePolicy = capabilities?.username
  const [identifier, setIdentifier] = useState("")
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [revealed, setRevealed] = useState(false)
  const [touched, setTouched] = useState(false)
  const availability = useAvailability(register, username)
  const { busy, error } = register
  const normalized = normalizeIdentifier(identifier, defaultPhoneCountry)
  // The documents every sign-up accepts, at their current versions.
  const required = (capabilities?.agreements ?? []).filter((a) =>
    capabilities?.registration.agreements.includes(a.key)
  )
  const [agreed, setAgreed] = useState(false)
  const accepted = agreed
    ? required.map(({ key, version }) => ({ key, version }))
    : undefined

  // What the last request sent: its errors stick to their field until that
  // field changes, not to what a later, locally refused try held.
  const [sent, setSent] = useState<RegisterInput | null>(null)
  const serverField = error ? fieldOf(error.code) : null
  const server = (field: "identifier" | "username" | "password") =>
    serverField === field &&
    sent &&
    (field === "identifier"
      ? sent.identifier === normalized
      : field === "username"
        ? sent.username === username.trim()
        : sent.password === password)
      ? describe(error)
      : null
  const unavailable = (s: Status) =>
    s && typeof s === "object" ? describe(s.code) : null

  const identifierError =
    server("identifier") ??
    (touched && !identifier.trim()
      ? t("validation.emailOrPhoneRequired")
      : touched && identifierKind(identifier) === "other"
        ? t("validation.emailInvalid")
        : null)
  const localUsername = validateUsername(username, usernamePolicy)
  const localPassword = passwordPolicy.issue(
    password,
    username.trim(),
    normalized
  )
  const usernameError =
    server("username") ??
    unavailable(availability.username) ??
    (touched && !username.trim()
      ? t("validation.usernameRequired")
      : touched && localUsername === "username_too_short"
        ? t("validation.usernameTooShort", {
            min: usernamePolicy?.min_length ?? 0,
          })
        : touched && localUsername === "username_too_long"
          ? t("validation.usernameTooLong", {
              max: usernamePolicy?.max_length ?? 0,
            })
          : touched && localUsername
            ? describe(localUsername)
            : null)
  const passwordError = server("password") ?? (touched ? localPassword : null)

  return (
    <div className="flex flex-col gap-5">
      <form
        className="flex flex-col gap-4"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          const input = {
            identifier: normalized,
            username: username.trim(),
            password,
            agreements: accepted,
          }
          setTouched(true)
          if (
            (required.length > 0 && !agreed) ||
            !input.identifier ||
            identifierKind(input.identifier) === "other" ||
            !input.username ||
            localUsername ||
            localPassword ||
            unavailable(availability.username)
          )
            return
          setSent(input)
          void register.register(input)
        }}
      >
        {error && !serverField && <FormAlert>{describe(error)}</FormAlert>}
        <TextField
          id="authui-register-identifier"
          label={t("fields.emailOrPhone")}
          icon={Mail01Icon}
          name="email"
          type="text"
          inputMode="email"
          autoComplete="email"
          autoCapitalize="none"
          spellCheck={false}
          placeholder={t("fields.emailPlaceholder")}
          value={identifier}
          error={identifierError}
          onChange={(e) => setIdentifier(e.target.value)}
        />
        <TextField
          id="authui-register-username"
          label={t("fields.username")}
          icon={UserIcon}
          name="username"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          value={username}
          error={usernameError}
          trailing={<StatusIcon status={availability.username} />}
          onChange={(e) => setUsername(e.target.value)}
        />
        <PasswordField
          id="authui-register-password"
          label={t("fields.password")}
          icon={Key02Icon}
          name="new-password"
          autoComplete="new-password"
          value={password}
          error={passwordError}
          hint={passwordPolicy.hint}
          revealed={revealed}
          onRevealedChange={setRevealed}
          onChange={(e) => setPassword(e.target.value)}
          extra={
            <InputGroupButton
              size="icon-xs"
              tabIndex={-1}
              aria-label={t("fields.generatePassword")}
              title={t("fields.generatePassword")}
              onClick={() => {
                setPassword(generatePassword(capabilities?.password.min_length))
                setRevealed(true)
              }}
            >
              <HugeiconsIcon icon={SparklesIcon} />
            </InputGroupButton>
          }
        />
        {required.length > 0 && (
          <AgreementCheck
            agreements={required}
            checked={agreed}
            disabled={busy}
            invalid={touched && !agreed}
            onChange={setAgreed}
          />
        )}
        <SubmitButton busy={busy}>{t("register.submit")}</SubmitButton>
      </form>
      {!hideProviders && (
        <ProviderButtons
          mode="register"
          providers={providers}
          renderSolana={renderSolana}
          onOutcome={login.resume}
          returnTo={returnTo}
          inviteCode={inviteCode}
          agreements={accepted}
          disabled={busy || (required.length > 0 && !agreed)}
        />
      )}
      {legal && (
        <div className="text-center text-xs text-balance text-muted-foreground [&_a]:underline [&_a]:underline-offset-3 [&_a:hover]:text-foreground">
          {legal}
        </div>
      )}
    </div>
  )
}

function VerifyRegistration({ register }: { register: RegisterController }) {
  const { t, error: describe } = useMessages()
  const { state, busy, error } = register
  const [code, setCode] = useState("")
  const [resent, setResent] = useState(false)
  const [abandoning, setAbandoning] = useState(false)
  const cooldown = useCooldown(30, true, error)
  if (state.step !== "verify") return null
  const verify = (value = code) => {
    if (!value.trim() || busy) return
    setCode("")
    setResent(false)
    void register.verify(value)
  }
  const resend = async () => {
    setResent(false)
    if (await register.resend()) {
      setResent(true)
      cooldown.start()
    }
  }

  if (abandoning)
    return (
      <div className="flex flex-col gap-5">
        <StepHeader
          title={t("verify.cancelConfirmTitle")}
          description={t("verify.cancelBody", { identifier: state.identifier })}
        />
        {error && <FormAlert>{describe(error)}</FormAlert>}
        <Button
          variant="destructive"
          size="lg"
          className="w-full"
          disabled={busy}
          onClick={() => void register.abandon()}
        >
          {busy && <Spinner />}
          {t("verify.cancelRegistration")}
        </Button>
        <Button
          variant="ghost"
          className="w-full"
          disabled={busy}
          onClick={() => setAbandoning(false)}
        >
          {t("verify.keepRegistration")}
        </Button>
      </div>
    )

  return (
    <form
      className="flex flex-col gap-5"
      noValidate
      onSubmit={(e) => {
        e.preventDefault()
        verify()
      }}
    >
      <StepHeader
        icon={MailSend01Icon}
        title={
          state.channel === "phone"
            ? t("verify.titlePhone")
            : t("verify.titleEmail")
        }
        description={`${t("verify.codeSentTo", { destination: state.identifier })} ${t("verify.instructions")}`}
      />
      {error && <FormAlert>{describe(error)}</FormAlert>}
      {resent && !error && !busy && (
        <FormAlert tone="success">{t("verify.codeSent")}</FormAlert>
      )}
      <CodeField
        label={t("fields.verificationCode")}
        value={code}
        onChange={setCode}
        onComplete={verify}
        invalid={!!error}
        disabled={busy}
      />
      <SubmitButton busy={busy} disabled={!code.trim()}>
        {state.channel === "phone"
          ? t("verify.submitPhone")
          : t("verify.submitEmail")}
      </SubmitButton>
      <p className="flex flex-wrap items-center justify-center gap-x-1.5 text-sm text-muted-foreground">
        {t("verify.didntReceive")}
        <TextButton
          disabled={busy || cooldown.left > 0}
          onClick={() => void resend()}
        >
          {cooldown.left > 0
            ? t("common.resendIn", { seconds: cooldown.left })
            : t("verify.resend")}
        </TextButton>
      </p>
      <TextButton
        className="self-center text-muted-foreground"
        disabled={busy}
        onClick={() => setAbandoning(true)}
      >
        {t("verify.cancelRegistration")}
      </TextButton>
    </form>
  )
}

function Registered({ onSignIn }: { onSignIn?: () => void }) {
  const { t } = useMessages()
  return (
    <div className="flex flex-col gap-5" role="status">
      <StepHeader
        icon={CheckmarkCircle02Icon}
        title={t("verify.success")}
        description={t("register.complete")}
      />
      {onSignIn && (
        <Button size="lg" className="w-full" onClick={onSignIn}>
          {t("signIn.submit")}
        </Button>
      )}
    </div>
  )
}

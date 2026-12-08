import {
  AlertCircleIcon,
  CheckmarkCircle02Icon,
  Mail01Icon,
  UserAdd01Icon,
} from "@hugeicons/core-free-icons"
import { HugeiconsIcon } from "@hugeicons/react"
import { cn } from "cn"
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"

import type { InvitationLink } from "#authui/client/client"
import type { Membership, UserProfile } from "#authui/client/generated/wire"
import { useMessages } from "#authui/i18n/context"
import { useAuthClient, useCapabilities } from "#authui/react/context"
import { useTask } from "#authui/react/task"
import { useAuth } from "#authui/react/useAuth"
import { useLogin } from "#authui/react/useLogin"
import { AuthUiRoot } from "#authui/scope"
import { Button } from "#authui/ui/button"
import { Spinner } from "#authui/ui/spinner"
import { ContactSignIn } from "./ContactSignIn.tsx"
import { useSignedIn, type SignedInResult } from "./host.ts"
import { isEntryStep } from "./labels.ts"
import { FormAlert, StepHeader, SubmitButton } from "./parts.tsx"
import {
  SignInFlow,
  type SignInFlowProps,
  type SignInStep,
} from "./SignInFlow.tsx"

// How a signed-out invitee signs in or signs up:
// - "auto" (default): follows /capabilities. Offers password sign-in and
//   registration with a switch to email/phone code when passwordless is
//   enabled, or opens directly on email/phone code when password registration
//   is not mounted.
// - "contact": signs in or signs up by email or phone code (ContactSignIn).
// - "password": password sign-in and registration (SignInFlow) only.
export type AcceptInvitationSignIn = "auto" | "contact" | "password"

export type AcceptInvitationProps = Omit<
  SignInFlowProps,
  "inviteCode" | "initialTab"
> & {
  // From the invitation link: readInvitation(location.hash).
  invitation?: InvitationLink | null
  // How a signed-out invitee signs in or signs up. Default "auto".
  signIn?: AcceptInvitationSignIn
  // Pre-fills the contact field in contact-code sign-in; proves nothing.
  initialIdentifier?: string
  // The group and role joined; null when signing up with the invitation
  // accepted it.
  onAccepted?: (membership: Membership | null) => void
  className?: string
}

// A role in words: `root:admin` is "admin".
const roleName = (role: string) => role.slice(role.indexOf(":") + 1)

// The contact a sign-up left unproven: one no code could reach.
const unproven = (user: UserProfile | null) =>
  !user
    ? null
    : user.email && !user.email_verified
      ? user.email
      : user.phone_number && !user.phone_verified
        ? user.phone_number
        : null

// The invitation landing page (Frontend.InvitePath). Signed out, it signs in,
// or signs up with the invitation (by password or contact code), which then
// holds its role: at once where no code can be sent, the address left
// unproven. Signed in, it accepts the invitation into the account.
export function AcceptInvitation({
  invitation,
  signIn = "auto",
  initialIdentifier,
  onAccepted,
  className,
  ...flow
}: AcceptInvitationProps) {
  const { t, error: describe } = useMessages()
  const client = useAuthClient()
  const { capabilities } = useCapabilities()
  const { status, user } = useAuth()
  const { busy, error, run } = useTask()
  const [accepted, setAccepted] = useState<{
    membership: Membership | null
  } | null>(null)
  // The entry the visitor last used in the password flow, and whether the
  // server confirmed this sign-in created a new account (which already
  // consumed the invitation).
  const entry = useRef<SignInStep | null>(null)
  const registered = useRef(false)
  const latestFlow = useRef(flow)
  const latestOnAccepted = useRef(onAccepted)
  useEffect(() => {
    latestFlow.current = flow
    latestOnAccepted.current = onAccepted
  })

  const accept = useCallback((membership: Membership | null) => {
    setAccepted({ membership })
    latestOnAccepted.current?.(membership)
  }, [])

  // A sign-in under way stays on screen until it finishes, though its
  // session starts before its last steps (backup codes, agreements, passkey).
  const [signingIn, setSigningIn] = useState(false)

  const hasInvitation = Boolean(invitation)
  useEffect(() => {
    if (!hasInvitation) return
    let wasAuthed = client.getSnapshot().status === "authenticated"
    const offRegistered = client.onRegistered(() => {
      registered.current = true
      setSigningIn(true)
    })
    const offSession = client.subscribe(() => {
      const next = client.getSnapshot().status
      if (wasAuthed && next === "anonymous") {
        registered.current = false
        setSigningIn(false)
      }
      wasAuthed = next === "authenticated"
    })
    return () => {
      offRegistered()
      offSession()
    }
  }, [client, hasInvitation])

  const handleSignedIn = useCallback(
    (result: SignedInResult) => {
      const created = registered.current || entry.current === "register"
      registered.current = false
      setSigningIn(false)
      if (created) accept(null)
      latestFlow.current.onSignedIn?.(result)
    },
    [accept]
  )

  const contactSignedIn = useSignedIn({
    onSignedIn: handleSignedIn,
    navigate: flow.navigate,
    returnTo: flow.returnTo,
  })
  const contactLogin = useLogin({ onSignedIn: contactSignedIn })

  const canContact = Boolean(
    capabilities?.passwordless.enabled &&
    capabilities.passwordless.channels.length > 0
  )
  const canPasswordRegister = Boolean(
    !capabilities?.route_groups ||
    capabilities.route_groups.includes("registration")
  )
  const defaultMethod: "contact" | "password" =
    signIn === "contact"
      ? "contact"
      : signIn === "password"
        ? "password"
        : canContact && !canPasswordRegister
          ? "contact"
          : "password"
  const [choice, setChoice] = useState<"contact" | "password" | null>(null)
  const activeMethod: "contact" | "password" =
    signIn === "auto" ? (choice ?? defaultMethod) : defaultMethod
  const canSwitchToContact = signIn === "auto" && canContact
  const canSwitchToPassword = signIn === "auto"

  const initialPasswordTab = invitation?.kind === "email" ? "register" : "login"
  const [passwordStep, setPasswordStep] =
    useState<SignInStep>(initialPasswordTab)

  const contactStep: SignInStep =
    contactLogin.state.step === "credentials"
      ? "login"
      : contactLogin.state.step
  const contactActive =
    activeMethod === "contact" &&
    (contactLogin.busy ||
      (contactLogin.state.step !== "credentials" &&
        contactLogin.state.step !== "done"))

  const current =
    signingIn || contactActive || status === "signed_out"
      ? "sign_in"
      : status === "signed_in"
        ? "accept"
        : null

  useEffect(() => {
    if (
      hasInvitation &&
      !accepted &&
      current === "sign_in" &&
      activeMethod === "contact"
    )
      latestFlow.current.onStepChange?.(contactStep)
  }, [hasInvitation, accepted, current, activeMethod, contactStep])

  const switchMethod = (next: "contact" | "password") => {
    entry.current = null
    setSigningIn(false)
    contactLogin.reset()
    if (next === "password") setPasswordStep(initialPasswordTab)
    setChoice(next)
  }

  const card = (children: ReactNode) => (
    <AuthUiRoot className={cn("w-full max-w-md", className)}>
      <section className="flex flex-col gap-5 rounded-xl bg-card p-6 text-sm text-card-foreground shadow-sm ring-1 ring-foreground/10">
        {children}
      </section>
    </AuthUiRoot>
  )

  if (!invitation)
    return card(
      <div role="alert">
        <StepHeader
          icon={AlertCircleIcon}
          title={t("invitation.title")}
          description={t("invitation.missingLink")}
        />
      </div>
    )
  if (accepted) {
    const role = accepted.membership?.role
    // Signed up with the invitation where no code could be sent.
    const address = accepted.membership ? null : unproven(user)
    return card(
      <div role="status" className="flex flex-col gap-3">
        <StepHeader
          icon={CheckmarkCircle02Icon}
          title={t("invitation.accepted")}
          description={
            role
              ? t("invitation.joinedAs", { role: roleName(role) })
              : undefined
          }
        />
        {address && (
          <p className="text-muted-foreground">
            {t("invitation.unproven", { address })}
          </p>
        )}
      </div>
    )
  }
  if (current === null)
    return card(
      <div
        role="status"
        className="flex items-center justify-center gap-2 py-6 text-muted-foreground"
      >
        <Spinner />
        {t("common.loading")}
      </div>
    )
  if (current === "accept")
    return card(
      <form
        className="flex flex-col gap-5"
        onSubmit={(e) => {
          e.preventDefault()
          void run(async () =>
            accept(await client.redeemInvitation(invitation.code))
          )
        }}
      >
        <StepHeader
          icon={UserAdd01Icon}
          title={t("invitation.title")}
          description={t("invitation.acceptDescription")}
        />
        {error && <FormAlert>{describe(error)}</FormAlert>}
        <SubmitButton busy={busy}>{t("invitation.accept")}</SubmitButton>
      </form>
    )
  if (activeMethod === "contact")
    return card(
      <div className="flex flex-col gap-4">
        <ContactSignIn
          controller={contactLogin}
          title={t("invitation.title")}
          description={t("invitation.contactDescription")}
          defaultPhoneCountry={flow.defaultPhoneCountry}
          initialIdentifier={initialIdentifier}
          returnTo={flow.returnTo}
          inviteCode={invitation.code}
          providers={flow.providers}
          renderSolana={flow.renderSolana}
          hideProviders={flow.hideProviders}
          footer={flow.footer}
        />
        {canSwitchToPassword && contactLogin.state.step === "credentials" && (
          <Button
            type="button"
            variant="ghost"
            className="w-full"
            disabled={contactLogin.busy}
            onClick={() => switchMethod("password")}
          >
            {t("invitation.usePassword")}
          </Button>
        )}
      </div>
    )
  return card(
    <>
      <div className="flex flex-col gap-1.5">
        <h1 className="text-lg leading-tight font-semibold">
          {t("invitation.title")}
        </h1>
        {isEntryStep(passwordStep) && (
          <p className="text-sm text-muted-foreground">
            {invitation.kind === "email"
              ? t("invitation.signUpDescription")
              : t("invitation.signInDescription")}
          </p>
        )}
      </div>
      <SignInFlow
        {...flow}
        inviteCode={invitation.code}
        initialTab={initialPasswordTab}
        onStepChange={(step) => {
          setPasswordStep(step)
          // A sign-up accepts the invitation, at once when no code is sent:
          // stay here until it lands rather than offer to accept it again.
          if (isEntryStep(step)) {
            entry.current = step
            setSigningIn(step === "register")
          } else if (step !== "done") setSigningIn(true)
          if (step === "verify_registration") entry.current = "register"
          flow.onStepChange?.(step)
        }}
        onSignedIn={handleSignedIn}
      />
      {canSwitchToContact && isEntryStep(passwordStep) && (
        <Button
          type="button"
          variant="outline"
          size="lg"
          className="w-full"
          onClick={() => switchMethod("contact")}
        >
          <HugeiconsIcon icon={Mail01Icon} strokeWidth={2} />
          {t("invitation.useCode")}
        </Button>
      )}
    </>
  )
}

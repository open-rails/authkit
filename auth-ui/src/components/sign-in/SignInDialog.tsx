import { cn } from "cn"
import { useRef, useState } from "react"

import { useMessages } from "#authui/i18n/context"
import { useRegistration } from "#authui/react/registration"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "#authui/ui/dialog"
import type { SignInMode } from "./host.ts"
import { SignInFlow, type SignInStep } from "./SignInFlow.tsx"
import { entryText, isEntryStep } from "./labels.ts"
import type { SignInPanelProps } from "./SignInPanel.tsx"
import {
  ProviderLinkOptions,
  type ProviderLinkOptionsProps,
} from "./ProviderLinkOptions.tsx"

export type SignInDialogProps = Omit<SignInPanelProps, "initialTab"> & {
  /** Link existing-account providers only; never offers sign-in or registration. */
  mode?: "signIn" | "link"
  acquireSolanaSigner?: ProviderLinkOptionsProps["acquireSolanaSigner"]
  onLinked?: () => void
  open: boolean
  onOpenChange: (open: boolean) => void
  // Read each time the dialog opens.
  initialTab?: SignInMode
  // false while a host overlay (e.g. a wallet picker) sits above the dialog:
  // the page stays interactive and an outside click does not dismiss it.
  modal?: boolean
}

// Closes itself after sign-in (after backup codes are acknowledged); until
// then it cannot be dismissed on the backup-codes screen.
export function SignInDialog({
  mode,
  acquireSolanaSigner,
  onLinked,
  ...props
}: SignInDialogProps) {
  return mode === "link" ? (
    <ProviderLinkDialog
      {...props}
      acquireSolanaSigner={acquireSolanaSigner}
      onLinked={onLinked}
    />
  ) : (
    <SessionSignInDialog {...props} />
  )
}

function ProviderLinkDialog({
  open,
  onOpenChange,
  modal = true,
  title,
  description,
  logo,
  header,
  className,
  navigate,
  acquireSolanaSigner,
  onLinked,
}: SignInDialogProps) {
  const { t } = useMessages()
  const [walletOpen, setWalletOpen] = useState(false)
  const acquire = acquireSolanaSigner
    ? async () => {
        setWalletOpen(true)
        try {
          return await acquireSolanaSigner()
        } finally {
          setWalletOpen(false)
        }
      }
    : undefined
  return (
    <Dialog
      open={open}
      modal={modal && !walletOpen}
      disablePointerDismissal={!modal || walletOpen}
      onOpenChange={onOpenChange}
    >
      <DialogContent
        className={cn(
          "max-h-[calc(100dvh-2rem)] gap-5 overflow-y-auto sm:max-w-md",
          className
        )}
      >
        <DialogHeader className="gap-1.5 pr-8 text-left">
          {logo}
          <DialogTitle>{title ?? t("account.providers.add")}</DialogTitle>
          <DialogDescription>
            {description ?? t("account.providers.available")}
          </DialogDescription>
        </DialogHeader>
        {header}
        <ProviderLinkOptions
          navigate={navigate}
          acquireSolanaSigner={acquire}
          onLinked={() => {
            onLinked?.()
            onOpenChange(false)
          }}
        />
      </DialogContent>
    </Dialog>
  )
}

function SessionSignInDialog({
  open,
  onOpenChange,
  logo,
  title,
  description,
  header,
  className,
  onSignedIn,
  modal = true,
  ...flow
}: SignInDialogProps) {
  const [step, setStep] = useState<SignInStep>(flow.initialTab ?? "login")
  const popup = useRef<HTMLDivElement>(null)
  const blocking = open && step === "backup_codes"

  return (
    <Dialog
      open={open}
      modal={modal}
      disablePointerDismissal={blocking || !modal}
      onOpenChange={(next) => {
        if (!next && blocking) return
        onOpenChange(next)
      }}
    >
      <DialogContent
        ref={popup}
        showCloseButton={!blocking}
        initialFocus={() =>
          popup.current?.querySelector<HTMLElement>(
            "input:not([type=hidden]):not([hidden]):not(:disabled)"
          ) ?? true
        }
        className={cn(
          "max-h-[calc(100dvh-2rem)] gap-5 overflow-y-auto sm:max-w-md",
          className
        )}
      >
        <EntryHeader
          logo={logo}
          title={title}
          description={description}
          step={step}
          inviteCode={flow.inviteCode}
        />
        {header}
        <SignInFlow
          {...flow}
          onSignedIn={(result) => {
            onSignedIn?.(result)
            onOpenChange(false)
          }}
          onStepChange={(s) => {
            setStep(s)
            flow.onStepChange?.(s)
          }}
        />
      </DialogContent>
    </Dialog>
  )
}

// Mounted with the open dialog only, so a closed one reads nothing.
function EntryHeader({
  logo,
  title,
  description,
  step,
  inviteCode,
}: Pick<SignInDialogProps, "logo" | "title" | "description" | "inviteCode"> & {
  step: SignInStep
}) {
  const { t } = useMessages()
  const entry = entryText(t, useRegistration(inviteCode).available)
  return (
    <DialogHeader className="gap-1.5 pr-8 text-left">
      {logo && <div className="mb-2 flex">{logo}</div>}
      <DialogTitle className="text-lg leading-tight font-semibold">
        {title ?? entry.title}
      </DialogTitle>
      <DialogDescription className={cn(!isEntryStep(step) && "sr-only")}>
        {description ?? entry.description}
      </DialogDescription>
    </DialogHeader>
  )
}

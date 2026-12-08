import { Link01Icon, LinkSquare02Icon } from "@hugeicons/core-free-icons"
import { useEffect, useState } from "react"

import type { OAuthConsent } from "../../client/types.ts"
import { useMessages } from "../../i18n/context.ts"
import {
  sessionIdentity,
  useAuthClient,
  useSession,
} from "../../react/context.ts"
import { toAuthKitError } from "../../react/task.ts"
import { Button } from "../../ui/button.tsx"
import { Spinner } from "../../ui/spinner.tsx"
import { pageLocale } from "./lib.ts"
import { PanelRoot } from "./panel-root.tsx"
import { ConfirmDialog, ErrorNotice, PanelCard, SettingRow } from "./shared.tsx"

export interface ConnectedAppsPanelProps {
  className?: string
}

/**
 * The apps the user signed in to with this account, through groups' OAuth
 * clients ("Sign in with ..."), and disconnecting one: it loses access, its
 * refresh tokens end, and it is told. Hidden when there are none.
 */
export function ConnectedAppsPanel({ className }: ConnectedAppsPanelProps) {
  return (
    <PanelRoot className={className}>
      <ConnectedAppsCard />
    </PanelRoot>
  )
}

function ConnectedAppsCard() {
  const { t, language } = useMessages()
  const client = useAuthClient()
  const key = sessionIdentity(useSession())
  const authed = key.startsWith("authenticated:")
  const [nonce, setNonce] = useState(0)
  const request = `${key}|${nonce}`
  const [loaded, setLoaded] = useState<{
    request: string
    apps: OAuthConsent[] | null
    error: unknown
  } | null>(null)
  const [confirm, setConfirm] = useState<OAuthConsent | null>(null)
  const [pending, setPending] = useState<string | null>(null)
  const [actionError, setActionError] = useState<unknown>(null)

  useEffect(() => {
    if (!authed) return
    const ctl = new AbortController()
    client.getOAuthConsents(ctl.signal).then(
      (page) => setLoaded({ request, apps: page.data, error: null }),
      (err: unknown) => {
        if (!ctl.signal.aborted)
          setLoaded({ request, apps: null, error: toAuthKitError(err) })
      }
    )
    return () => ctl.abort()
  }, [client, authed, request])

  const current =
    authed && loaded?.request.startsWith(`${key}|`) ? loaded : null
  const apps = current?.apps ?? null
  const error = actionError ?? current?.error ?? null

  if (!error && !apps?.length) return null
  const disconnect = async (app: OAuthConsent) => {
    setPending(app.client_id)
    setActionError(null)
    try {
      await client.revokeOAuthConsent(app.client_id)
      setNonce((n) => n + 1)
    } catch (err) {
      setActionError(err)
    } finally {
      setPending(null)
    }
  }
  return (
    <PanelCard
      icon={Link01Icon}
      title={t("account.connectedApps.title")}
      description={t("account.connectedApps.description")}
    >
      {error !== null && (
        <div className="px-5 py-4 sm:px-6">
          <ErrorNotice error={error} />
        </div>
      )}
      {apps?.map((app) => (
        <SettingRow
          key={app.client_id}
          icon={LinkSquare02Icon}
          title={app.group_name ?? app.client_name}
          description={t("account.connectedApps.since", {
            date: new Intl.DateTimeFormat(pageLocale(language), {
              dateStyle: "medium",
            }).format(new Date(app.granted_at)),
          })}
          actions={
            <Button
              variant="outline"
              size="sm"
              disabled={pending !== null}
              onClick={() => setConfirm(app)}
            >
              {pending === app.client_id && <Spinner />}
              {t("account.connectedApps.disconnect")}
            </Button>
          }
        />
      ))}
      <ConfirmDialog
        open={!!confirm}
        onOpenChange={(open) => !open && setConfirm(null)}
        title={t("account.connectedApps.confirmTitle", {
          app: confirm?.group_name ?? confirm?.client_name ?? "",
        })}
        description={t("account.connectedApps.confirmDescription", {
          app: confirm?.group_name ?? confirm?.client_name ?? "",
        })}
        confirmLabel={t("account.connectedApps.disconnect")}
        destructive
        onConfirm={() => {
          const app = confirm
          setConfirm(null)
          if (app) void disconnect(app)
        }}
      />
    </PanelCard>
  )
}

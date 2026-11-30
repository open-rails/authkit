import { useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import {
  createAuthClient,
  createIssuerClient,
  readInvitation,
  readSetupToken,
  transportFailure,
  readAuthKitError,
} from "@openrails/auth-ui/client"
import {
  AuthAdmin,
  UsersAdmin,
  UsersOverviewChart,
  UsersOverviewTiles,
  createAdminClient,
} from "@openrails/auth-ui/admin"
import {
  AcceptInvitation,
  AccountSecurity,
  NotificationBell,
  NotificationInbox,
  AuthUiProvider,
  OwnerSetup,
  SignInDialog,
} from "@openrails/auth-ui"
import {
  AuthProvider,
  useSession,
  useUser,
  useNotificationUnread,
  useNotifications,
} from "@openrails/auth-ui/react"

const params = new URLSearchParams(location.search)
const baseUrl = params.has("limited")
  ? "/limited/v1"
  : params.has("unproved")
    ? "/unproved/v1"
    : params.has("firstrun")
      ? "/firstrun/v1"
      : params.has("noemail")
        ? "/noemail/v1"
        : "/auth/v1"
// Transparent public-boundary coverage only: real methods and results are
// unchanged. No arguments, credentials or response data are recorded.
function observe<T extends object>(target: T, boundary: string): T {
  const wrappers = new Map<PropertyKey, unknown>()
  return new Proxy(target, {
    get(object, property, receiver) {
      const value = Reflect.get(object, property, receiver)
      if (property === "notifications" && value && typeof value === "object") {
        if (!wrappers.has(property))
          wrappers.set(property, observe(value, `${boundary}.notifications`))
        return wrappers.get(property)
      }
      if (typeof value !== "function") return value
      if (!wrappers.has(property))
        wrappers.set(property, (...args: unknown[]) => {
          void window
            .__criticalMethod?.(`${boundary}.${String(property)}`)
            .catch(() => {})
          return Reflect.apply(value, object, args)
        })
      return wrappers.get(property)
    },
  })
}
const client = observe(
  createAuthClient({
    baseUrl,
    refreshLeadSeconds: 5,
    ...(params.has("isolated")
      ? {
          sessionKeyName: "critical:isolated-session-key",
          sessionHint: { key: "critical:isolated-session-hint" },
          fetch: (input: RequestInfo | URL, init?: RequestInit) => {
            const request = new Request(
              new URL(String(input), location.href),
              init
            )
            request.headers.set("X-Critical-Tenant", "isolated")
            return fetch(request)
          },
        }
      : {}),
  }),
  "AuthClient"
)
const issuer = observe(
  createIssuerClient({
    issuer: location.origin,
    clientId: "critical-issuer",
    redirectUri: "/issuer-return",
    scope: "openid profile email",
    persist: false,
    dpop: true,
  }),
  "IssuerClient"
)
if (location.pathname === "/issuer-return") {
  void issuer.completeSignIn()
}
const events: {
  kind: string
  userId?: string
  status?: string
  hasAccessToken?: boolean
  profileUserId?: string
  email?: string
}[] = []
client.onRegistered(({ userId }) =>
  events.push({
    kind: "registered",
    userId,
    status: client.getSnapshot().status,
    hasAccessToken: !!client.getAccessToken(),
  })
)
client.subscribe(() =>
  events.push({ kind: "session", status: client.getSnapshot().status })
)
const admin = observe(
  createAdminClient({ auth: client, baseUrl }),
  "AdminClient"
)
Object.assign(window, {
  ak: {
    client,
    issuer,
    admin,
    events,
    createAuthClient,
    createAdminClient,
    transportFailure,
    readAuthKitError,
  },
})

// The unread hook alone, with its defaults.
function UnreadProbe() {
  const { unread } = useNotificationUnread()
  return <output data-testid="unread-probe">{String(unread)}</output>
}

function NotificationProbe() {
  const inbox = useNotifications()
  return (
    <>
      <output data-testid="notification-count">{inbox.items.length}</output>
      <output data-testid="notification-first">
        {inbox.items[0]?.id ?? ""}
      </output>
    </>
  )
}

export function App() {
  const session = useSession()
  const { user } = useUser()
  const [open, setOpen] = useState(false)
  const scopeUser =
    session.status === "authenticated" ? session.userId : undefined
  useEffect(() => {
    events.push({
      kind: "profile",
      userId: scopeUser,
      profileUserId: user?.id,
      email: user?.email ?? undefined,
    })
  }, [scopeUser, user?.id, user?.email])
  return (
    <main>
      <output data-testid="session-status">{session.status}</output>
      <output data-testid="session-user">
        {session.status === "authenticated" ? session.userId : ""}
      </output>
      {params.has("notifications") && <NotificationProbe />}
      {params.has("unread-probe") && <UnreadProbe />}
      {params.has("notification-widgets") && (
        <>
          <NotificationBell renderItem={(item) => <p>{item.origin.id}</p>} />
          <div data-testid="notification-inbox">
            <NotificationInbox
              pageSize={1}
              renderItem={
                params.has("notification-default")
                  ? () => null
                  : (item) => <p>{item.origin.id}</p>
              }
            />
          </div>
        </>
      )}
      <output data-testid="profile-email">{user?.email ?? ""}</output>
      {params.has("owner-setup") && (
        <OwnerSetup
          token={readSetupToken(location.hash)}
          navigate={(to) => {
            history.replaceState(null, "", to)
            events.push({ kind: "owner-ready" })
          }}
        />
      )}
      {params.has("accept-invitation") && (
        <AcceptInvitation
          invitation={readInvitation(location.hash)}
          onAccepted={(membership) =>
            events.push({ kind: "accepted", status: membership?.role })
          }
        />
      )}
      {session.status === "authenticated" && params.has("admin-group") && (
        <AuthAdmin
          key={session.userId}
          auth={client}
          baseUrl={baseUrl}
          basePath="/team"
          group={params.get("admin-group")!}
          users={false}
          sections={["members", "api-keys"]}
        />
      )}
      {session.status === "authenticated" && params.has("admin-users") && (
        <UsersAdmin
          key={session.userId}
          auth={client}
          baseUrl={baseUrl}
          basePath="/directory"
          language={params.get("admin-language") ?? undefined}
        />
      )}
      {session.status === "authenticated" && params.has("users-overview") && (
        // A host's own page: the overview's pieces, no console or router.
        <section key={session.userId}>
          <UsersOverviewTiles auth={client} baseUrl={baseUrl} />
          <UsersOverviewChart auth={client} baseUrl={baseUrl} days={7} />
        </section>
      )}
      <button onClick={() => setOpen(true)}>Open sign in</button>
      <button onClick={() => void client.signOut()}>Sign out</button>
      <SignInDialog
        open={open}
        onOpenChange={setOpen}
        initialTab={params.has("register") ? "register" : "login"}
      />
      {session.status === "authenticated" && (
        <AccountSecurity
          sections={["contact", "twoFactor", "delete"]}
          onDeleted={() => events.push({ kind: "deleted" })}
        />
      )}
    </main>
  )
}

createRoot(document.getElementById("root")!).render(
  <AuthProvider client={client}>
    <AuthUiProvider>
      <App />
    </AuthUiProvider>
  </AuthProvider>
)

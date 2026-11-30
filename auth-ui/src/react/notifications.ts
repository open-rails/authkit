import { useCallback, useEffect, useMemo, useSyncExternalStore } from "react"
import type { AuthClient, NotificationListOptions } from "../client/client.ts"
import type { NotificationItem, NotificationPage } from "../client/types.ts"
import { sessionIdentity, useAuthClient, useSession } from "./context.ts"
import { createResource } from "./resource.ts"
import { useWake } from "./wake.ts"

// useNotifications is one account-scoped page. Pass its nextCursor to another
// page request; changing the session immediately hides the previous account.
export function useNotifications(options: NotificationListOptions = {}) {
  const client = useAuthClient()
  const session = useSession()
  const user = session.status === "authenticated" ? session.userId : null
  const { limit, cursor, unread, dismissed } = options
  const resource = useMemo(
    () =>
      createResource<NotificationPage>((signal) =>
        client.notifications.list({ limit, cursor, unread, dismissed }, signal)
      ),
    [client, limit, cursor, unread, dismissed]
  )
  const snapshot = useSyncExternalStore(
    resource.subscribe,
    resource.getSnapshot,
    resource.getSnapshot
  )
  useEffect(() => {
    resource.ensure(user)
    return () => {
      resource.ensure(null)
    }
  }, [resource, user])
  useEffect(
    () =>
      client.notifications.subscribe(() => {
        void resource.reload()
      }),
    [client, resource]
  )
  const current = user !== null && snapshot.key === user
  return {
    items: current ? (snapshot.data?.items ?? []) : [],
    nextCursor: current ? (snapshot.data?.next_cursor ?? "") : "",
    loading: current && snapshot.loading,
    error: current ? snapshot.error : null,
    refresh: useCallback(() => resource.reload(), [resource]),
    setRead: client.notifications.setRead,
    setDismissed: client.notifications.setDismissed,
  }
}

export interface NotificationInboxOptions {
  pageSize?: number
  unread?: boolean
  dismissed?: boolean
}

// AuthKit's largest notifications page.
const MAX_PAGE = 100

function inboxResource(
  client: AuthClient,
  identity: string | null,
  options: NotificationInboxOptions
) {
  const pageSize = options.pageSize ?? 20
  // How many items the view has asked for; a reload reads that many again.
  let shown = pageSize
  const owned = () =>
    identity !== null && sessionIdentity(client.getSnapshot()) === identity
  const list = (
    limit: number,
    cursor: string | undefined,
    signal: AbortSignal
  ) =>
    client.notifications.list(
      { limit, unread: options.unread, dismissed: options.dismissed, cursor },
      signal
    )
  const resource = createResource<NotificationPage>(async (signal) => {
    if (!owned()) return null
    const items = new Map<string, NotificationItem>()
    let cursor: string | undefined
    for (let wanted = shown; wanted > 0; wanted -= MAX_PAGE) {
      const result = await list(Math.min(wanted, MAX_PAGE), cursor, signal)
      for (const item of result.items) items.set(item.id, item)
      cursor = result.next_cursor || undefined
      if (!cursor) break
    }
    return { items: [...items.values()], next_cursor: cursor ?? "" }
  })
  return {
    ...resource,
    // Reads the next page only and appends it.
    loadMore: () => {
      const snapshot = resource.getSnapshot()
      if (snapshot.loading || !snapshot.data?.next_cursor)
        return Promise.resolve()
      return resource.extend(async (current, signal) => {
        if (!owned()) return null
        const page = await list(pageSize, current.next_cursor, signal)
        shown += pageSize
        const items = new Map(current.items.map((item) => [item.id, item]))
        for (const item of page.items) items.set(item.id, item)
        return { items: [...items.values()], next_cursor: page.next_cursor }
      })
    },
  }
}

function useInbox(options: NotificationInboxOptions) {
  const client = useAuthClient()
  const session = useSession()
  const identity =
    session.status === "authenticated" ? sessionIdentity(session) : null
  const { pageSize, unread, dismissed } = options
  const resource = useMemo(
    () => inboxResource(client, identity, { pageSize, unread, dismissed }),
    [client, identity, pageSize, unread, dismissed]
  )
  const snapshot = useSyncExternalStore(
    resource.subscribe,
    resource.getSnapshot,
    resource.getSnapshot
  )
  useEffect(() => {
    resource.ensure(identity)
    return () => resource.ensure(null)
  }, [resource, identity])
  useEffect(
    () =>
      client.notifications.subscribe(() => {
        void resource.reload()
      }),
    [client, resource]
  )
  const current = identity !== null && snapshot.key === identity
  return {
    resource,
    state: {
      items: current ? (snapshot.data?.items ?? []) : [],
      signedOut: identity === null,
      loading: identity !== null && (!current || snapshot.loading),
      loadingMore:
        current && snapshot.loading && Boolean(snapshot.data?.items.length),
      error: current ? snapshot.error : null,
      hasMore: current && Boolean(snapshot.data?.next_cursor),
      // Every mounted view reads again.
      reload: client.notifications.refresh,
      loadMore: resource.loadMore,
      setRead: client.notifications.setRead,
      setDismissed: client.notifications.setDismissed,
    },
  }
}

/** Cursor-paged inbox belonging to the current AuthProvider session. */
export function useNotificationInbox(options: NotificationInboxOptions = {}) {
  return useInbox(options).state
}

/**
 * A bounded unread-present indicator, not a guessed total count. It reads
 * again when the page is shown, focused or back online, and after any
 * view's change; `reload` reads it alone.
 */
export function useNotificationUnread() {
  const { resource, state } = useInbox({ unread: true, pageSize: 1 })
  useWake(() => void resource.reload(), !state.signedOut)
  return {
    unread: state.items.length > 0,
    signedOut: state.signedOut,
    loading: state.loading,
    error: state.error,
    reload: resource.reload,
  }
}

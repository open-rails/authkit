// Keeps a session's tokens fresh with one timer. A token's expiry is its
// lifetime counted from when this browser received it, so a wrong local clock
// moves no refresh; refreshes never come closer than MIN_INTERVAL_MS, and
// failures back off.

const MAX_TIMER = 2_147_483_647
const MIN_INTERVAL_MS = 30_000
const FIRST_RETRY_MS = 5_000
const MAX_RETRY_MS = 300_000

// Local-clock expiry (epoch ms) of a token received at receivedAt: the
// response's expires_in (RFC 6749 §5.1), else the token's exp - iat.
export function localExpiry(
  expiresIn: unknown,
  claims: { exp?: unknown; iat?: unknown },
  receivedAt: number
): number | null {
  if (typeof expiresIn === "number" && Number.isFinite(expiresIn))
    return receivedAt + Math.max(0, expiresIn) * 1000
  const { exp, iat } = claims
  if (typeof exp === "number" && typeof iat === "number")
    return receivedAt + Math.max(0, exp - iat) * 1000
  return null
}

export type RefresherOptions = {
  // Refresh this long before expiry, at most half the token's lifetime.
  leadMs: number
  // One refresh; true when it committed fresh tokens (which call plan).
  refresh: () => Promise<boolean>
  // Whether a failed refresh is retried: a session or restore remains.
  pending: () => boolean
  // The earliest the server allows another attempt (Retry-After), epoch ms.
  notBefore?: () => number
  // Refresh while the page is hidden. Otherwise a planned refresh waits until
  // the page is shown again (a request in between refreshes on its own 401);
  // a restore (now) runs regardless.
  whileHidden?: boolean
  // Runs when the first start begins and the last one ends.
  onStart?: () => void
  onStop?: () => void
}

export function createRefresher(o: RefresherOptions) {
  let starts = 0
  let timer: ReturnType<typeof setTimeout> | null = null
  let due: number | null = null
  let retries = 0
  // A restore: runs while hidden.
  let urgent = false
  // Bumped by plan/cancel: a refresh in flight then no longer owns the timer.
  let epoch = 0

  const disarm = () => {
    if (timer !== null) clearTimeout(timer)
    timer = null
  }
  const arm = () => {
    disarm()
    if (!starts || due === null) return
    const wait = Math.min(Math.max(0, due - Date.now()), MAX_TIMER)
    timer = setTimeout(() => void fire(), wait)
  }
  const hidden = () =>
    !o.whileHidden &&
    typeof document !== "undefined" &&
    document.visibilityState === "hidden"

  async function fire() {
    disarm()
    if (!starts || due === null || (hidden() && !urgent)) return
    const owner = epoch
    if (await o.refresh()) return
    if (owner !== epoch || !starts || !o.pending()) return
    const backoff = Math.min(FIRST_RETRY_MS * 2 ** retries++, MAX_RETRY_MS)
    due = Math.max(Date.now() + backoff, o.notBefore?.() ?? 0)
    arm()
  }

  const onVisible = () => {
    if (due === null || (hidden() && !urgent)) return
    if (Date.now() >= due) void fire()
    else arm()
  }
  const onOnline = () => {
    if (retries > 0) due = Date.now()
    onVisible()
  }

  return {
    // Plans the refresh of a token received at receivedAt that expires at
    // expiresAt (local clock, see localExpiry); null plans none.
    plan(receivedAt: number, expiresAt: number | null) {
      epoch++
      retries = 0
      urgent = false
      if (expiresAt === null) {
        due = null
        disarm()
        return
      }
      const lifetime = Math.max(0, expiresAt - receivedAt)
      due = Math.max(
        expiresAt - Math.min(o.leadMs, lifetime / 2),
        receivedAt + MIN_INTERVAL_MS
      )
      arm()
    },
    // The session ended: nothing to refresh.
    cancel() {
      epoch++
      retries = 0
      urgent = false
      due = null
      disarm()
    },
    // Refreshes now (a restore), retrying with backoff while pending.
    now() {
      epoch++
      retries = 0
      urgent = true
      due = Date.now()
      void fire()
    },
    running: () => starts > 0,
    // Counted: the refresher runs until every start's stop has been called.
    start(): () => void {
      if (starts++ === 0) {
        if (typeof document !== "undefined")
          document.addEventListener("visibilitychange", onVisible)
        if (typeof window !== "undefined")
          window.addEventListener("online", onOnline)
        arm()
        o.onStart?.()
      }
      let stopped = false
      return () => {
        if (stopped) return
        stopped = true
        if (--starts > 0) return
        disarm()
        if (typeof document !== "undefined")
          document.removeEventListener("visibilitychange", onVisible)
        if (typeof window !== "undefined")
          window.removeEventListener("online", onOnline)
        o.onStop?.()
      }
    },
  }
}

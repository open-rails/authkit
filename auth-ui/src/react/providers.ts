import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import type { SignInResult } from "../client/authResult.ts"
import type { AuthClient, RedirectResult } from "../client/client.ts"
import { AuthKitError } from "../client/errors.ts"
import type { FreshAuth } from "../client/types.ts"
import type { GuardOptions } from "./account.ts"
import { useAuthClient, useCapabilities, useUser } from "./context.ts"
import { toAuthKitError, unguarded, useTask } from "./task.ts"

export type ContactVerificationState =
  | { step: "idle" }
  // change: the code confirms a new address for the account. challenge: the
  // code's.
  | {
      step: "code_sent"
      identifier: string
      challenge: string
      change?: "email" | "phone"
    }
  | { step: "done"; identifier: string }

// Proves an address with a one-time code: one already on the account
// (request), or a new email or phone for it (change, which needs a recent
// sign-in).
export function useContactVerification(options: GuardOptions = {}) {
  const client = useAuthClient()
  const guard = options.guard ?? unguarded
  const { refetch } = useUser()
  const { busy, error, run, clearError } = useTask()
  const [state, setState] = useState<ContactVerificationState>({
    step: "idle",
  })

  const request = useCallback(
    (identifier: string) =>
      run(async () => {
        const id = identifier.trim()
        const { challenge } = await client.requestVerification({
          identifier: id,
        })
        setState({ step: "code_sent", identifier: id, challenge })
      }),
    [client, run]
  )

  const sendChange = useCallback(
    (change: "email" | "phone", identifier: string) =>
      guard(() =>
        change === "email"
          ? client.changeEmail(identifier)
          : client.changePhone(identifier)
      ),
    [client, guard]
  )

  const change = useCallback(
    (input: { email: string } | { phoneNumber: string }) =>
      run(async () => {
        const [kind, value] =
          "email" in input
            ? (["email", input.email.trim()] as const)
            : (["phone", input.phoneNumber.trim()] as const)
        const { challenge } = await sendChange(kind, value)
        setState({
          step: "code_sent",
          identifier: value,
          challenge,
          change: kind,
        })
      }),
    [run, sendChange]
  )

  const resend = useCallback(
    () =>
      run(async () => {
        if (state.step !== "code_sent") return
        const { identifier, change } = state
        const { challenge } = change
          ? await sendChange(change, identifier)
          : await client.requestVerification({ identifier })
        setState({ ...state, challenge })
      }),
    [client, run, sendChange, state]
  )

  const confirm = useCallback(
    (code: string) =>
      run(async () => {
        if (state.step !== "code_sent") return
        await client.confirmVerification({
          identifier: state.identifier,
          challenge: state.challenge,
          code: code.trim(),
        })
        setState({ step: "done", identifier: state.identifier })
        void refetch()
      }),
    [client, run, state, refetch]
  )

  const removePhone = useCallback(
    () =>
      run(async () => {
        await guard(() => client.removePhone())
        void refetch()
      }),
    [client, guard, run, refetch]
  )

  const reset = useCallback(() => {
    clearError()
    setState({ step: "idle" })
  }, [clearError])

  return {
    state,
    busy,
    error,
    request,
    change,
    resend,
    confirm,
    removePhone,
    reset,
  }
}

export type LinkedProvider = {
  id: string
  name: string
  linked: boolean
  supportsLink: boolean
  supportsLogin: boolean
}

export type LinkedProvidersOptions = GuardOptions & {
  // Where provider linking sends the browser. Default location.assign.
  navigate?: (url: string) => void
}

// External login providers from /capabilities, joined with the user's links.
export function useLinkedProviders(options: LinkedProvidersOptions = {}) {
  const client = useAuthClient()
  const guard = options.guard ?? unguarded
  const { capabilities, loading: capsLoading } = useCapabilities()
  const { user, loading: userLoading, refetch } = useUser()
  const { busy, error, run } = useTask()
  const navigate = useRef(options.navigate)
  useEffect(() => {
    navigate.current = options.navigate
  })

  const providers: LinkedProvider[] = useMemo(() => {
    const linked = new Set(user?.providers.map((p) => p.provider) ?? [])
    const available = (capabilities?.external_login_providers ?? []).map(
      (p) => ({
        id: p.id,
        name: p.name,
        linked: linked.has(p.id),
        supportsLink: p.supports_link,
        supportsLogin: p.supports_login,
      })
    )
    // A disabled provider can still be linked to the account. Keep it in the
    // account list while offering only the live catalog for new links.
    for (const id of linked) {
      // The dedicated wallet projection owns its address and verification UI.
      if (id === "solana") continue
      if (!available.some((p) => p.id === id))
        available.push({
          id,
          name: id,
          linked: true,
          supportsLink: false,
          supportsLogin: false,
        })
    }
    return available
  }, [capabilities, user])

  // Leaves the page; the return lands as #flow=link (useOidcCallback).
  const link = useCallback(
    (provider: string) =>
      run(async () => {
        const url = await guard(() => client.startProviderLink(provider))
        ;(navigate.current ?? ((u: string) => window.location.assign(u)))(url)
      }),
    [client, guard, run]
  )

  const unlink = useCallback(
    (provider: string) =>
      run(async () => {
        await guard(() => client.unlinkProvider(provider))
        await refetch()
      }),
    [client, guard, run, refetch]
  )

  return {
    providers,
    loading: capsLoading || userLoading,
    busy,
    error,
    link,
    unlink,
  }
}

type Settled<T> = { result: T | null; error: AuthKitError | null }

type Entry<T> = {
  hash: string
  promise: Promise<Settled<T>>
  settled: boolean
  mounts: number
}

// Consumes an OIDC fragment once per navigation: deduplicates React StrictMode
// double-invokes and session-change remounts after the fragment was scrubbed,
// without caching empty-hash no-ops or stale results across SPA navigations.
function acquire<T>(
  memo: WeakMap<AuthClient, Entry<T>>,
  client: AuthClient,
  consume: () => Promise<T | null>
): Entry<T> {
  const hash = globalThis.location?.hash ?? ""
  let entry = memo.get(client)
  if (entry && hash && hash !== entry.hash) entry = undefined
  if (!entry) {
    const created: Entry<T> = {
      hash,
      promise: consume().then(
        (result) => ({ result, error: null }),
        (err: unknown) => ({ result: null, error: toAuthKitError(err) })
      ),
      settled: false,
      mounts: 0,
    }
    entry = created
    memo.set(client, created)
    void created.promise.then((s) => {
      created.settled = true
      if (s.result === null && s.error === null) {
        if (memo.get(client) === created) memo.delete(client)
        return
      }
      if (created.mounts === 0) {
        queueMicrotask(() => {
          if (created.mounts === 0 && memo.get(client) === created)
            memo.delete(client)
        })
      }
    })
  }
  entry.mounts++
  return entry
}

function release<T>(
  memo: WeakMap<AuthClient, Entry<T>>,
  client: AuthClient,
  entry: Entry<T>
) {
  entry.mounts = Math.max(0, entry.mounts - 1)
  if (entry.mounts === 0 && entry.settled) {
    queueMicrotask(() => {
      if (entry.mounts === 0 && memo.get(client) === entry) memo.delete(client)
    })
  }
}

// Subscribes the live mount to a once-per-fragment result.
function useSettled<T>(
  memo: WeakMap<AuthClient, Entry<T>>,
  client: AuthClient,
  consume: () => Promise<T | null>,
  onSettled?: (settled: Settled<T>) => void
) {
  const [state, setState] = useState<Settled<T> | null>(null)
  const latest = useRef(onSettled)
  const runConsume = useRef(consume)
  useEffect(() => {
    latest.current = onSettled
    runConsume.current = consume
  })
  useEffect(() => {
    let live = true
    const entry = acquire(memo, client, () => runConsume.current())
    void entry.promise.then((settled) => {
      if (!live) return
      setState(settled)
      latest.current?.(settled)
    })
    return () => {
      live = false
      release(memo, client, entry)
    }
  }, [memo, client])
  return state
}

const redirects = new WeakMap<AuthClient, Entry<RedirectResult>>()

// Callback route: trades AuthKit's redirect fragment for its result once.
// result is undefined while pending, null when the URL carried none.
export function useOidcCallback(
  options: { onResult?: (result: RedirectResult | null) => void } = {}
) {
  const client = useAuthClient()
  const onResult = options.onResult
  const state = useSettled(
    redirects,
    client,
    () => client.completeRedirect(),
    (s) => {
      if (!s.error) onResult?.(s.result)
    }
  )
  return state
    ? { result: state.result, error: state.error }
    : { result: undefined, error: null }
}

const stepUps = new WeakMap<AuthClient, Entry<FreshAuth>>()

// A page an OIDC step-up returned to (`#code=` / `#error=`): adopts the
// re-authenticated session once. freshAuth is null when there was none.
export function useStepUpReturn(): {
  pending: boolean
  freshAuth: FreshAuth | null
  error: AuthKitError | null
} {
  const client = useAuthClient()
  const state = useSettled(stepUps, client, () => client.completeStepUp())
  return {
    pending: !state,
    freshAuth: state?.result ?? null,
    error: state?.error ?? null,
  }
}

export type VerifyLinkState =
  | { status: "pending" }
  | { status: "verified"; signedIn: boolean; returnTo?: string }
  | { status: "continuation"; continuation: SignInResult }
  | { status: "error"; error: AuthKitError }

// One confirmation per client and token. The confirm itself changes the
// session, so hosts that remount per session would otherwise resend a
// single-use token and report it as expired.
const linkConfirmations = new WeakMap<
  AuthClient,
  Map<string, Promise<VerifyLinkState>>
>()

function confirmLink(client: AuthClient, token: string) {
  let byToken = linkConfirmations.get(client)
  if (!byToken) linkConfirmations.set(client, (byToken = new Map()))
  let result = byToken.get(token)
  if (!result) {
    result = client.confirmVerification({ token }).then(
      (out): VerifyLinkState =>
        !out
          ? { status: "verified", signedIn: false }
          : out.status === "complete" && !(out.agreements_due?.length ?? 0)
            ? {
                status: "verified",
                signedIn: true,
                returnTo: out.return_to ?? undefined,
              }
            : { status: "continuation", continuation: out },
      (err: unknown): VerifyLinkState => ({
        status: "error",
        error: toAuthKitError(err),
      })
    )
    byToken.set(token, result)
  }
  return result
}

// Verification link route: confirms the link token once per client, across
// StrictMode and remounts. "verified" with signedIn when AuthKit also opened
// a session.
export function useVerifyLink(
  token: string | null | undefined
): VerifyLinkState {
  const client = useAuthClient()
  const [state, setState] = useState<{
    token: string
    value: VerifyLinkState
  } | null>(null)

  useEffect(() => {
    if (!token) return
    let live = true
    void confirmLink(client, token).then((value) => {
      if (live) setState({ token, value })
    })
    return () => {
      live = false
    }
  }, [client, token])

  if (!token)
    return {
      status: "error",
      error: new AuthKitError(0, {
        type: "local",
        code: "invalid_link",
        message: "verification link has no token",
      }),
    }
  return state?.token === token ? state.value : { status: "pending" }
}

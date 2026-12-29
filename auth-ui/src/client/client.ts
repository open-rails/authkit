import { toSignInResult } from "./authResult.ts"
import type { AuthResult } from "./generated/wire.ts"
import type { PendingSignIn, SignInResult } from "./authResult.ts"
import type { AuthErrorCode } from "./codes.ts"
import {
  AuthKitError,
  AuthSessionChangedError,
  errorMetadata,
  readAuthKitError,
} from "./errors.ts"
import {
  adoptStoredDPoPKey,
  deleteDPoPKey,
  hasDPoPKey,
  loadDPoPKey,
  nonceFor,
  withServerNonce,
  type DPoPKey,
  type DPoPNonces,
} from "./dpop.ts"
import { decodeAccessClaims } from "./jwt.ts"
import type { AccessClaims } from "./jwt.ts"
import { randomNonce, waitForPopup } from "./popup.ts"
import { createRefresher, localExpiry } from "./refresher.ts"
import {
  createResourceTokens,
  type ResourceRequest,
  type ResourceToken,
  type ResourceTokenOptions,
} from "./resource.ts"
import { safeReturnTo } from "./returnTo.ts"
import {
  clearSessionHintCookie,
  hasSessionHintCookie,
  isSameOriginUrl,
} from "./sessionHintCookie.ts"
import { asksForStepUp } from "./stepUp.ts"
import type {
  AgreementRef,
  Availability,
  BackupCodes,
  Capabilities,
  CodeChallenge,
  FreshAuth,
  EventPage,
  PersonalAccessToken,
  PersonalAccessTokenCreated,
  ListPage,
  Membership,
  OAuthAuthorizationRequest,
  OAuthAuthorizationResult,
  OAuthConsent,
  OIDCStart,
  PermissionSet,
  PublicUser,
  Session,
  SessionEvent,
  SignInKey,
  SolanaLinkedAccount,
  SolanaSignInOutput,
  TokenSet,
  TwoFactorFactor,
  TwoFactorFactorCreated,
  TwoFactorMethod,
  TwoFactorSetup,
  UserAgreements,
  UserProfile,
  UserSecurity,
} from "./types.ts"
import { createInWindow, type PasskeyWindowLabels } from "./passkeyWindow.ts"
import {
  creationOptions,
  getAssertion,
  registrationBody,
  windowRegistrationBody,
} from "./webauthn.ts"

// Durable refresh-token home for mounts without the refresh cookie. Cookie
// mounts (the browser default) need none: the token never reaches script.
export type RefreshTokenStorage = {
  get(): string | null
  set(token: string | null): void
}

// A non-secret "this browser is signed in" note: it renders the signed-in
// shell before the cookie restore finishes and syncs tabs. It never holds a
// token; the refresh token stays in its HttpOnly cookie, the access token in
// memory.
export type SessionHint = {
  userId: string
  username?: string
  // Epoch ms after which the hint is ignored.
  expiresAt: number
}

export type SessionHintOptions = {
  // Default localStorage.
  storage?: Storage
  // Default "authkit:session:<baseUrl>".
  key?: string
  // How long a hint is trusted without a refresh. Default 30 days.
  ttlSeconds?: number
}

// An AuthKit route refused because the account has no proven address (403
// verification_required, reason contact_unproven).
export type ContactProofRequest = {
  identifier: string
  channel: string
}

// Resolves true once the address is proven; the refused request is then
// retried once.
export type ContactProofHandler = (
  request: ContactProofRequest
) => Promise<boolean>

export type AuthClientOptions = {
  // AuthKit JSON API mount. Default "/auth/v1".
  baseUrl?: string
  // Browser OIDC mount (outside the API prefix). Default "/oidc".
  oidcBaseUrl?: string
  fetch?: typeof fetch
  storage?: RefreshTokenStorage
  // Sent as ?lang= (AuthKit's highest-priority language selector).
  language?: () => string | null | undefined
  // Refresh this long before access-token expiry. Default 300.
  refreshLeadSeconds?: number
  // Signed-in hint for instant restore and cross-tab sync; false disables.
  sessionHint?: SessionHintOptions | false
  // Enables getResourceToken and resourceFetch: the OAuth client this
  // frontend exchanges the session through for other services' APIs.
  resourceTokens?: ResourceTokenOptions
  // Bind this browser's sign-in sessions to a DPoP key (RFC 9449): their
  // access tokens then go with a proof of the key, never as bearer tokens.
  // Default true: AuthKit refuses an unbound sign-in (capabilities dpop:
  // required). False waits for that refusal before binding.
  dpop?: boolean
  // IndexedDB name for this native session's DPoP key. Default
  // "authkit:session-key:<baseUrl>". Hosts routing separate account directories
  // at one URL must use stable distinct names and sessionHint keys. This only
  // selects browser key storage; the host still selects the account directory.
  sessionKeyName?: string
}

export type AuthSession =
  // hint: this browser was signed in; restore is pending, including outages.
  | { status: "loading"; hint?: SessionHint }
  | {
      status: "anonymous"
      reason: "initial" | "signed_out" | "expired" | "verification_required"
      // A refresh that now needs another step (a second factor, enrollment).
      continuation: PendingSignIn | null
    }
  | {
      status: "authenticated"
      accessToken: string
      userId: string
      claims: AccessClaims
      // Local-clock epoch ms: receipt plus the token's lifetime (expires_in).
      expiresAt: number | null
    }

// The server confirmed that this completed sign-in created the account.
// Delivered after its credentials are available, before session subscribers.
export type RegistrationEvent = { userId: string }

// A browser OIDC redirect result, read from the page's fragment.
export type RedirectResult =
  | { kind: "sign_in"; result: SignInResult; provider?: string }
  | { kind: "linked"; provider?: string }
  | { kind: "error"; code: string; flow: string; provider?: string }

export type PopupResult =
  | { ok: true; result: SignInResult; provider?: string }
  | { ok: false; reason: "blocked" | "closed" | "timeout" | "session_changed" }
  | { ok: false; reason: "provider_error"; code: string; provider?: string }

export type RequestOptions = {
  body?: unknown
  // An array repeats its key, once per value.
  query?: Record<
    string,
    string | number | boolean | readonly string[] | null | undefined
  >
  signal?: AbortSignal
  // Override the session bearer (e.g. an enrollment token); null sends none.
  bearer?: string | null
  // After restore, refuse before sending unless this is still the account.
  // Local guard only: never serialized into a request.
  expectedUserId?: string
}

// A factor enrollment's answer; auth is the sign-in it finished, if any.
export type TwoFactorEnrolled = Omit<TwoFactorFactorCreated, "auth"> & {
  auth: SignInResult | null
}

export type LinkFragment = {
  status: string
  channel: string
  token: string
  returnTo?: string
}

// 401 codes that mean "this bearer is stale", as opposed to a wrong password or code.
const STALE_BEARER = new Set<AuthErrorCode>([
  "token_expired",
  "invalid_token",
  "session_revoked",
  "unauthenticated",
  "unknown_kid",
])
const MFA_POLICY_REFUSALS = new Set<AuthErrorCode>([
  "2fa_enrollment_required",
  "2fa_required",
])
// A proxy failure, malformed response or generic rejection does not prove
// the refresh credential is invalid. Only AuthKit's session refusals do.
const TERMINAL_REFRESH = new Set<AuthErrorCode>([
  "invalid_token",
  "token_expired",
  "session_revoked",
  "unauthenticated",
  "no_session",
  "account_disabled",
  "user_banned",
])

type Listener = () => void
type Rec = Record<string, unknown>

const rec = (v: unknown): Rec =>
  v !== null && typeof v === "object" ? (v as Rec) : {}
const str = (v: unknown): string | undefined =>
  typeof v === "string" && v ? v : undefined

const trimSlash = (s: string) => s.replace(/\/+$/, "")
const segment = encodeURIComponent

export type AuthClient = ReturnType<typeof createAuthClient>

export function createAuthClient(options: AuthClientOptions = {}) {
  const baseUrl = trimSlash(options.baseUrl ?? "/auth/v1")
  const oidcBaseUrl = trimSlash(options.oidcBaseUrl ?? "/oidc")
  const doFetch: typeof fetch = (...args) =>
    (options.fetch ?? globalThis.fetch)(...args)
  const storage = options.storage
  const leadMs = (options.refreshLeadSeconds ?? 300) * 1000

  // --- signed-in hint ---------------------------------------------------------

  const hintOptions =
    options.sessionHint === false ? null : (options.sessionHint ?? {})
  const hintKey = hintOptions?.key ?? `authkit:session:${baseUrl}`
  const hintTtlMs = (hintOptions?.ttlSeconds ?? 30 * 86_400) * 1000
  const hintStore = (): Storage | null => {
    if (!hintOptions) return null
    if (hintOptions.storage) return hintOptions.storage
    try {
      return typeof localStorage === "undefined" ? null : localStorage
    } catch {
      return null
    }
  }
  const readHint = (): SessionHint | null => {
    try {
      const raw = hintStore()?.getItem(hintKey)
      if (!raw) return null
      const h = rec(JSON.parse(raw))
      const userId = str(h.userId)
      const expiresAt = typeof h.expiresAt === "number" ? h.expiresAt : 0
      if (!userId || expiresAt <= Date.now()) return null
      return { userId, username: str(h.username), expiresAt }
    } catch {
      return null
    }
  }
  const writeHint = (hint: SessionHint | null) => {
    try {
      const store = hintStore()
      if (!store) return
      if (hint) store.setItem(hintKey, JSON.stringify(hint))
      else store.removeItem(hintKey)
    } catch {
      // storage unavailable (private mode, quota): the hint is optional
    }
  }

  // Persisted marker for an unconfirmed server logout: while set, startup and
  // refresh must finish revoking the cookie session instead of restoring it.
  const pendingLogoutKey = `${hintKey}:pending-logout`
  let pendingLogoutMemory = false
  const pendingLogoutStore = (): Storage | null => {
    if (hintOptions?.storage) return hintOptions.storage
    try {
      return typeof localStorage === "undefined" ? null : localStorage
    } catch {
      return null
    }
  }
  const readPendingLogout = (): boolean => {
    try {
      const store = pendingLogoutStore()
      if (store) return store.getItem(pendingLogoutKey) === "1"
    } catch {
      // fall back to in-memory marker
    }
    return pendingLogoutMemory
  }
  const writePendingLogout = (pending: boolean) => {
    pendingLogoutMemory = pending
    try {
      const store = pendingLogoutStore()
      if (!store) return
      if (pending) store.setItem(pendingLogoutKey, "1")
      else store.removeItem(pendingLogoutKey)
    } catch {
      // storage unavailable (private mode, quota)
    }
  }

  // --- DPoP-bound sessions ----------------------------------------------------

  const sessionKeyName =
    options.sessionKeyName ?? `authkit:session-key:${baseUrl}`
  let bindSessions = options.dpop ?? true
  const sessionKey = (): Promise<DPoPKey> => loadDPoPKey(sessionKeyName)
  // Server nonces by origin (RFC 9449 §8, §9): a proof carries its origin's,
  // so a browser whose clock is wrong is judged by the server's.
  const nonces: DPoPNonces = new Map()
  // A token is bound when it names a key (cnf.jkt, RFC 9449 §6.1).
  const boundToken = (token: string | null): boolean => {
    const cnf = token ? (decodeAccessClaims(token) as Rec | null)?.cnf : null
    return typeof cnf === "object" && cnf !== null && "jkt" in cnf
  }
  // Whether a call with token (none: a sign-in, a refresh) carries a proof.
  const needsProof = (token: string | null) =>
    token ? boundToken(token) : bindSessions
  // The credential headers of a call to target: a bound token goes as DPoP
  // with a proof, a bearer one as Bearer; a call with no token proves the
  // session key when sessions are bound. Callers await it only when
  // needsProof, so an unbound call goes out synchronously; a proving call
  // goes through withServerNonce.
  const plainHeaders = (token: string | null): Record<string, string> =>
    token ? { Authorization: `Bearer ${token}` } : {}
  const credentialHeaders = async (
    method: string,
    target: string,
    token: string | null
  ): Promise<Record<string, string>> => {
    if (!needsProof(token)) return plainHeaders(token)
    const key = await sessionKey()
    const proof = await key.proof(method, target, {
      accessToken: token ?? undefined,
      nonce: nonceFor(nonces, target),
    })
    return token
      ? { Authorization: `DPoP ${token}`, DPoP: proof }
      : { DPoP: proof }
  }
  const refusesProof = async (res: Response): Promise<boolean> => {
    if (res.status !== 401) return false
    const err = await readAuthKitError(res.clone()).catch(() => null)
    return err?.code === "sender_proof_required"
  }
  // A refusal that asks this call, sent without a proof, to prove a key: the
  // AuthKit requires DPoP-bound sessions.
  const asksForSessionKey = async (res: Response): Promise<boolean> => {
    if (bindSessions || !(await refusesProof(res))) return false
    bindSessions = true
    return true
  }

  let generation = 0
  const initialPendingLogout = readPendingLogout()
  const initialHint = initialPendingLogout ? null : readHint()
  let session: AuthSession = initialPendingLogout
    ? { status: "anonymous", reason: "signed_out", continuation: null }
    : initialHint
      ? { status: "loading", hint: initialHint }
      : { status: "loading" }
  const listeners = new Set<Listener>()
  const registrationListeners = new Set<(event: RegistrationEvent) => void>()
  let refreshing: { generation: number; promise: Promise<boolean> } | null =
    null
  let notBefore = { generation: -1, at: 0 }

  const emit = (next: AuthSession, registration?: RegistrationEvent) => {
    session = next
    if (registration) {
      for (const listener of registrationListeners) {
        try {
          listener(registration)
        } catch {
          // A host callback cannot invalidate a successful sign-in.
        }
      }
    }
    for (const listener of listeners) {
      try {
        listener()
      } catch {
        // one failing subscriber must not starve the rest
      }
    }
  }

  const accessToken = () =>
    session.status === "authenticated" ? session.accessToken : null

  const url = (base: string, path: string, query?: RequestOptions["query"]) => {
    const params = new URLSearchParams()
    for (const [k, v] of Object.entries(query ?? {})) {
      if (typeof v === "object" && v !== null)
        for (const item of v) params.append(k, item)
      else if (v !== undefined && v !== null && v !== "")
        params.set(k, String(v))
    }
    const lang = options.language?.()
    if (lang && !params.has("lang")) params.set("lang", lang)
    const qs = params.toString()
    return `${base}${path}${qs ? `?${qs}` : ""}`
  }

  // --- session state -------------------------------------------------------

  // mode "login" starts a new session; "refresh" continues the current one.
  const commit = (
    tokens: TokenSet,
    expected: number,
    mode: "login" | "refresh",
    created = false
  ) => {
    if (expected !== generation) throw new AuthSessionChangedError()
    if (mode === "refresh" && readPendingLogout())
      throw new AuthSessionChangedError()
    const claims = decodeAccessClaims(tokens.access_token) ?? {}
    const userId = claims.sub ?? ""
    if (
      mode === "refresh" &&
      session.status === "authenticated" &&
      session.userId !== userId
    ) {
      throw new AuthSessionChangedError()
    }
    if (mode === "login") {
      generation++
      writePendingLogout(false)
    }
    if (tokens.refresh_token) storage?.set(tokens.refresh_token)
    const receivedAt = Date.now()
    const expiresAt = localExpiry(tokens.expires_in, claims, receivedAt)
    const prior = readHint()
    writeHint({
      userId,
      username:
        str(claims.username) ??
        (prior?.userId === userId ? prior.username : undefined),
      expiresAt: Date.now() + hintTtlMs,
    })
    emit(
      {
        status: "authenticated",
        accessToken: tokens.access_token,
        userId,
        claims,
        expiresAt,
      },
      mode === "login" && created === true && userId ? { userId } : undefined
    )
    refresher.plan(receivedAt, expiresAt)
  }

  // Records the signed-in user's display name in the hint (access tokens need
  // not carry it), so the next reload can show it before /me answers.
  const rememberUsername = (userId: string, username: string) => {
    const hint = readHint()
    if (hint?.userId !== userId || hint.username === username) return
    writeHint({ ...hint, username })
  }

  let resources: ReturnType<typeof createResourceTokens> | null = null

  // keepHint: another tab already rewrote the hint.
  const publishAnonymous = (
    reason: "initial" | "signed_out" | "expired" | "verification_required",
    continuation: PendingSignIn | null = null,
    keepHint = false
  ) => {
    storage?.set(null)
    if (!keepHint) {
      writeHint(null)
      if (
        !continuation &&
        typeof document !== "undefined" &&
        isSameOriginUrl(baseUrl)
      )
        clearSessionHintCookie()
    }
    refresher.cancel()
    resources?.clear()
    emit({ status: "anonymous", reason, continuation })
  }

  const clear = (
    reason: "initial" | "signed_out" | "expired" | "verification_required",
    continuation: PendingSignIn | null = null,
    keepHint = false
  ) => {
    generation++
    publishAnonymous(reason, continuation, keepHint)
  }

  // --- refresh --------------------------------------------------------------

  const backoff = (gen: number, seconds?: number) => {
    notBefore = {
      generation: gen,
      at: Date.now() + Math.max(1000, (seconds ?? 5) * 1000),
    }
  }

  // The logout response clears the refresh cookie. Cookie-bearing requests
  // wait for it, or a sign-in answered first would have its cookie wiped.
  let signingOut: Promise<void> | null = null
  const cookieFetch: typeof fetch = async (...args) => {
    while (signingOut) await signingOut
    return doFetch(...args)
  }

  // The session ends: a refresh was refused, or now needs another step.
  const endRefresh = (
    current: AuthSession | null,
    continuation: PendingSignIn | null
  ) => {
    if (current) {
      clear(continuation ? "verification_required" : "expired", continuation)
      return
    }
    // Discovering no session on cold boot does not invalidate an independent
    // sign-in already in flight. Explicit logout and account changes still do.
    publishAnonymous(
      session.status === "anonymous" ? session.reason : "initial",
      continuation
    )
  }

  const refreshOnce = async (gen: number): Promise<boolean> => {
    if (readPendingLogout()) {
      await drainPendingLogout(gen)
      return false
    }
    const current = session.status === "authenticated" ? session : null
    let coldProbe = false
    // Every session is bound to this browser's key: with neither the key nor
    // a hint there is nothing to restore, so the page is signed out at once.
    // Skip creating a DPoP key for cross-origin probes so subsequent anonymous
    // visits keep the fast path.
    if (
      !current &&
      session.status === "loading" &&
      bindSessions &&
      !readHint() &&
      !hasSessionHintCookie() &&
      !(await hasDPoPKey(sessionKeyName)) &&
      gen === generation &&
      session.status === "loading"
    ) {
      coldProbe = true
      publishAnonymous("initial")
    }
    const body: Rec = { grant_type: "refresh_token" }
    const stored = storage?.get()
    if (stored) body.refresh_token = stored
    const target = url(baseUrl, "/token")
    const post = (prove: boolean) =>
      withServerNonce(nonces, target, async () =>
        cookieFetch(target, {
          method: "POST",
          credentials: "include",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            ...(prove ? await credentialHeaders("POST", target, null) : {}),
          },
          body: JSON.stringify(body),
        })
      )
    const proveInitial = !coldProbe && needsProof(null)
    let res: Response
    try {
      res = await post(proveInitial)
      // A refused proof may only have been spent already (a transport retry), or
      // signed with a key another tab's sign-in replaced: a fresh proof with the
      // stored key is tried before the refusal ends every tab's session.
      if (!coldProbe && (await refusesProof(res))) {
        bindSessions = true
        await adoptStoredDPoPKey(sessionKeyName)
        res = await post(true)
      }
    } catch {
      if (gen === generation) backoff(gen)
      return false
    }
    if (gen !== generation) return false
    if (!res.ok) {
      const err = await readAuthKitError(res)
      if (gen !== generation) return false
      if (
        (res.status === 401 && err.code === "sender_proof_required") ||
        ([400, 401, 403].includes(res.status) &&
          TERMINAL_REFRESH.has(err.code as AuthErrorCode))
      )
        endRefresh(current, null)
      else backoff(gen, err.retryAfterSeconds)
      return false
    }
    let result: SignInResult
    try {
      result = toSignInResult(await res.json())
    } catch {
      if (gen === generation) backoff(gen)
      return false
    }
    if (gen !== generation) return false
    if (result.status !== "complete") {
      endRefresh(current, result)
      return false
    }
    try {
      commit(result.token_set, gen, "refresh")
    } catch {
      return false
    }
    notBefore = { generation: -1, at: 0 }
    return true
  }

  // Single-flight per session generation; a refresh never outlives its session.
  const refresh = (): Promise<boolean> => {
    const gen = generation
    if (refreshing?.generation === gen) return refreshing.promise
    if (notBefore.generation === gen && Date.now() < notBefore.at)
      return Promise.resolve(false)
    const promise = refreshOnce(gen).finally(() => {
      if (refreshing?.promise === promise) refreshing = null
    })
    refreshing = { generation: gen, promise }
    return promise
  }

  // --- scheduler ----------------------------------------------------------------

  // Another tab signed in, out, or as someone else: follow it. The refresh
  // cookie is shared, so adopting is a refresh; signing out needs no request
  // because the other tab already ended the session.
  const onStorage = (e: StorageEvent) => {
    if (e.key === pendingLogoutKey) {
      if (readPendingLogout()) clear("signed_out", null, true)
      return
    }
    if (e.key !== hintKey && e.key !== null) return
    if (readPendingLogout()) {
      clear("signed_out", null, true)
      return
    }
    const hint = readHint()
    const current =
      session.status === "authenticated"
        ? session.userId
        : session.status === "loading"
          ? (session.hint?.userId ?? null)
          : null
    if (hint?.userId === current) return
    // Invalidate an in-flight restore as well as an authenticated session.
    clear("signed_out", null, true)
    if (hint) {
      emit({ status: "loading", hint })
      refresher.now()
    }
  }

  const readyWaiters = new Set<() => void>()

  // On same-origin cookie mounts, AuthKit pairs the HttpOnly refresh cookie
  // with a non-HttpOnly session presence hint cookie. When neither that cookie
  // nor a localStorage hint is present on cold boot, the visitor has no
  // session to restore and settles immediately without firing POST /token.
  const canSkipColdRestore = () =>
    !storage &&
    typeof document !== "undefined" &&
    isSameOriginUrl(baseUrl) &&
    !readHint() &&
    !hasSessionHintCookie()

  const refresher = createRefresher({
    leadMs,
    refresh: () => refresh(),
    pending: () => session.status !== "anonymous",
    notBefore: () => (notBefore.generation === generation ? notBefore.at : 0),
    onStart: () => {
      if (typeof window !== "undefined")
        window.addEventListener("storage", onStorage)
      if (readPendingLogout()) {
        if (session.status !== "anonymous" || session.reason !== "signed_out")
          publishAnonymous("signed_out")
        void drainPendingLogout(generation)
        return
      }
      if (session.status === "loading") {
        if (canSkipColdRestore()) publishAnonymous("initial")
        else refresher.now()
      }
    },
    onStop: () => {
      if (typeof window !== "undefined")
        window.removeEventListener("storage", onStorage)
      for (const settle of [...readyWaiters]) settle()
    },
  })

  // Restores the session from the refresh credential, then keeps it fresh
  // until the returned stop. Counted: every provider may start and stop it.
  const start = (): (() => void) => refresher.start()

  const abortError = (signal: AbortSignal) =>
    signal.reason !== undefined
      ? signal.reason
      : new DOMException("Aborted", "AbortError")

  // Resolves once a started client's restore has settled, so a request made
  // while the page loads carries the restored session instead of none.
  const ready = (signal?: AbortSignal | null): Promise<void> => {
    if (signal?.aborted) return Promise.reject(abortError(signal))
    if (!refresher.running() || session.status !== "loading")
      return Promise.resolve()
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        listeners.delete(settled)
        readyWaiters.delete(finish)
        signal?.removeEventListener("abort", onAbort)
      }
      const finish = () => {
        cleanup()
        resolve()
      }
      const settled = () => {
        if (session.status === "loading") return
        finish()
      }
      const onAbort = () => {
        cleanup()
        reject(abortError(signal!))
      }
      listeners.add(settled)
      readyWaiters.add(finish)
      signal?.addEventListener("abort", onAbort, { once: true })
    })
  }

  // Capture before ready(): even an already-resolved promise yields, allowing
  // another account to sign in before this request attaches its credential.
  // A cold restore may discover its first account, or confirm the saved hint.
  const requestOwner = () => ({
    generation,
    userId:
      session.status === "authenticated"
        ? session.userId
        : session.status === "loading"
          ? session.hint?.userId
          : undefined,
  })
  const checkRequestOwner = (owner: ReturnType<typeof requestOwner>) => {
    if (
      owner.generation !== generation ||
      (owner.userId !== undefined &&
        session.status === "authenticated" &&
        owner.userId !== session.userId)
    )
      throw new AuthSessionChangedError()
  }

  // --- transport ------------------------------------------------------------

  let proveContact: ContactProofHandler | null = null
  // One handler at a time (the latest wins); returns its unregister.
  const onContactProofRequired = (handler: ContactProofHandler) => {
    proveContact = handler
    return () => {
      if (proveContact === handler) proveContact = null
    }
  }
  // True when res is a contact_unproven refusal the handler has now resolved.
  const contactProven = async (
    res: Response,
    requestGeneration: number
  ): Promise<boolean> => {
    const handler = proveContact
    if (res.status !== 403 || !handler) return false
    const err = await readAuthKitError(res.clone()).catch(() => null)
    const meta = errorMetadata(err, "verification_required")
    const identifier = str(meta?.identifier)
    if (meta?.reason !== "contact_unproven" || !identifier) return false
    if (requestGeneration !== generation) throw new AuthSessionChangedError()
    return handler({ identifier, channel: str(meta.channel) ?? "email" })
  }

  const send = async (
    method: string,
    target: string,
    opts: RequestOptions,
    bearer: string | null
  ) => {
    // A tokenless proof binds the session a call issues; a GET issues none.
    const proves = bearer
      ? needsProof(bearer)
      : method !== "GET" && bindSessions
    const go = async () => {
      const headers: Record<string, string> = {
        Accept: "application/json",
        ...(proves
          ? await credentialHeaders(method, target, bearer)
          : plainHeaders(bearer)),
      }
      if (opts.body !== undefined) headers["Content-Type"] = "application/json"
      return cookieFetch(target, {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        signal: opts.signal,
        credentials: "same-origin",
      })
    }
    return proves ? withServerNonce(nonces, target, go, method) : go()
  }

  // One AuthKit call. Throws AuthKitError; an empty body resolves undefined.
  async function request<T = unknown>(
    method: string,
    path: string,
    opts: RequestOptions = {}
  ): Promise<T> {
    return (await exchange(method, path, opts)).body as T
  }

  async function exchange(
    method: string,
    path: string,
    opts: RequestOptions
  ): Promise<{ status: number; body: unknown }> {
    const owner = requestOwner()
    const target = url(baseUrl, path, opts.query)
    const explicit = opts.bearer !== undefined
    if (!explicit) {
      await ready(opts.signal)
      checkRequestOwner(owner)
    }
    if (
      opts.expectedUserId !== undefined &&
      (session.status !== "authenticated" ||
        session.userId !== opts.expectedUserId)
    ) {
      throw new AuthSessionChangedError()
    }
    const requestGeneration = owner.generation
    const bearer = explicit ? (opts.bearer ?? null) : accessToken()
    let res = await send(method, target, opts, bearer)
    if (!bearer && (await asksForSessionKey(res)))
      res = await send(method, target, opts, bearer)
    if ((res.status === 401 || res.status === 403) && !explicit && bearer) {
      const err = await readAuthKitError(res.clone())
      if (
        (res.status === 401 && STALE_BEARER.has(err.code as AuthErrorCode)) ||
        (res.status === 403 &&
          MFA_POLICY_REFUSALS.has(err.code as AuthErrorCode))
      ) {
        if (requestGeneration !== generation)
          throw new AuthSessionChangedError()
        if (await refresh()) {
          if (requestGeneration !== generation)
            throw new AuthSessionChangedError()
          const next = accessToken()
          if (next && next !== bearer)
            res = await send(method, target, opts, next)
        }
      }
    }
    // Proving the address may rotate the session: retry with the new bearer.
    if (await contactProven(res, requestGeneration)) {
      if (requestGeneration !== generation) throw new AuthSessionChangedError()
      res = await send(method, target, opts, explicit ? bearer : accessToken())
    }
    if (!res.ok) throw await readAuthKitError(res)
    const text = res.status === 204 ? "" : await res.text()
    return { status: res.status, body: text ? JSON.parse(text) : undefined }
  }

  // fetch for host APIs: attaches the session bearer and retries once after a
  // refresh on 401, unless it asks for a step-up. Never throws on HTTP status.
  async function authFetch(
    input: RequestInfo | URL,
    init: RequestInit = {}
  ): Promise<Response> {
    const owner = requestOwner()
    const original = input instanceof Request ? input.clone() : input
    const attempt = async (token: string | null, source: RequestInfo | URL) => {
      const target = source instanceof Request ? source.url : String(source)
      const go = async (req: RequestInfo | URL) => {
        const headers = new Headers(
          init.headers ?? (req instanceof Request ? req.headers : undefined)
        )
        if (token) {
          const method =
            init.method ?? (req instanceof Request ? req.method : "GET")
          for (const [name, value] of Object.entries(
            needsProof(token)
              ? await credentialHeaders(method.toUpperCase(), target, token)
              : plainHeaders(token)
          ))
            headers.set(name, value)
        }
        return doFetch(req, { ...init, headers })
      }
      if (!token || !needsProof(token)) return go(source)
      const method = (
        init.method ?? (source instanceof Request ? source.method : "GET")
      ).toUpperCase()
      // A Request's body is read once: each send takes a copy.
      return withServerNonce(
        nonces,
        target,
        () => go(source instanceof Request ? source.clone() : source),
        method
      )
    }
    await ready(
      init.signal ?? (input instanceof Request ? input.signal : undefined)
    )
    checkRequestOwner(owner)
    const requestGeneration = owner.generation
    const bearer = accessToken()
    let res = await attempt(bearer, input)
    const mfaPolicy =
      res.status === 403 && bearer
        ? MFA_POLICY_REFUSALS.has(
            (await readAuthKitError(res.clone())).code as AuthErrorCode
          )
        : false
    if (
      bearer &&
      ((res.status === 401 && !(await asksForStepUp(res))) || mfaPolicy)
    ) {
      if (requestGeneration !== generation) throw new AuthSessionChangedError()
      if (await refresh()) {
        if (requestGeneration !== generation)
          throw new AuthSessionChangedError()
        const next = accessToken()
        if (next && next !== bearer) res = await attempt(next, original)
      }
    }
    // A Request body is consumed; only plain inputs are retried.
    if (
      !(input instanceof Request) &&
      (await contactProven(res, requestGeneration))
    ) {
      if (requestGeneration !== generation) throw new AuthSessionChangedError()
      res = await attempt(accessToken(), input)
    }
    return res
  }

  // --- resource tokens -------------------------------------------------------

  resources = options.resourceTokens
    ? createResourceTokens(options.resourceTokens, {
        fetch: doFetch,
        nonces,
        session: async () => {
          await ready()
          let snap = session
          if (
            snap.status === "authenticated" &&
            snap.expiresAt !== null &&
            snap.expiresAt - Date.now() < 15_000
          ) {
            await refresh()
            snap = session
          }
          return snap.status === "authenticated"
            ? {
                token: snap.accessToken,
                userId: snap.userId,
                ...(boundToken(snap.accessToken) ? { key: sessionKey } : {}),
              }
            : null
        },
      })
    : null

  // --- generation-guarded flows ----------------------------------------------

  // Runs a sign-in call and commits the session a complete AuthResult
  // carries. Every other status is returned for the caller's next step.
  async function completeSignIn(
    call: () => Promise<unknown>
  ): Promise<SignInResult> {
    const gen = generation
    return signedIn(await call(), gen)
  }

  // A password sign-in parked at a code hands back a proof of the password;
  // confirmVerification sends it with that code so the account keeps it.
  let passwordProof: { identifier: string; proof: string } | null = null
  // Bot-challenge widgets mounted now (<Captcha>), newest last: code starts
  // carry a fresh token from the newest, when capabilities name a captcha.
  const captchas: Array<() => Promise<string>> = []
  const captchaToken = async (): Promise<string | undefined> => {
    const source = captchas[captchas.length - 1]
    // Without a token the server answers captcha_failed, which the form shows.
    return source ? source().catch(() => undefined) : undefined
  }

  function signedIn(body: unknown, gen: number): SignInResult {
    const result = toSignInResult(body)
    if (result.status !== "complete") {
      if (gen !== generation) throw new AuthSessionChangedError()
      if (result.status === "verification_required") {
        const { identifier, password_proof } = result.verification
        passwordProof = password_proof
          ? { identifier, proof: password_proof }
          : null
      }
      return result
    }
    commit(result.token_set, gen, "login", result.created)
    if (result.user) rememberUsername(result.user.id, result.user.username)
    return result
  }

  // Adopts the fresh token a same-session re-authentication answers with
  // (step-up, password change, factor enrollment).
  async function sameSession(
    call: () => Promise<unknown>
  ): Promise<SignInResult | null> {
    const gen = generation
    const body = await call()
    if (body === undefined) return null
    const result = toSignInResult(body)
    if (result.status === "complete") commit(result.token_set, gen, "refresh")
    return result
  }

  const sendLogout = async (bearer: string): Promise<Response> => {
    const target = url(baseUrl, "/logout")
    const call = (headers: Record<string, string>) =>
      doFetch(target, { method: "DELETE", credentials: "include", headers })
    if (needsProof(bearer))
      return withServerNonce(nonces, target, async () =>
        call(await credentialHeaders("DELETE", target, bearer))
      )
    return call(plainHeaders(bearer))
  }

  // Revokes the server session and clears its HttpOnly refresh cookie. When no
  // usable access token is available (idle expiry, boot retry after an earlier
  // failed logout, or logout during loading), exchanges the refresh credential
  // silently without committing a session so it can complete DELETE /logout.
  const revokeServerSession = async (
    bearer: string | null,
    storedRefresh: string | null
  ): Promise<void> => {
    if (bearer) {
      const res = await sendLogout(bearer)
      if (res.ok) return
      if (res.status !== 401) throw await readAuthKitError(res)
    }

    const tokenTarget = url(baseUrl, "/token")
    const body: Rec = { grant_type: "refresh_token" }
    if (storedRefresh) body.refresh_token = storedRefresh
    const hasKey = bindSessions && (await hasDPoPKey(sessionKeyName))
    const callToken = (headers: Record<string, string>) =>
      doFetch(tokenTarget, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...headers,
        },
        body: JSON.stringify(body),
      })
    const tokenRes = hasKey
      ? await withServerNonce(nonces, tokenTarget, async () =>
          callToken(await credentialHeaders("POST", tokenTarget, null))
        )
      : await callToken({})
    if (!tokenRes.ok) {
      const err = await readAuthKitError(tokenRes)
      if (
        (!hasKey && err.code === "sender_proof_required") ||
        ([400, 401, 403].includes(tokenRes.status) &&
          TERMINAL_REFRESH.has(err.code as AuthErrorCode))
      )
        return
      throw err
    }

    const result = toSignInResult(await tokenRes.json())
    if (result.status !== "complete" || !result.token_set.access_token) return
    const logoutRes = await sendLogout(result.token_set.access_token)
    if (!logoutRes.ok) throw await readAuthKitError(logoutRes)
  }

  const runServerLogout = (
    gen: number,
    bearer: string | null,
    storedRefresh: string | null,
    shouldDeleteKey: boolean
  ): Promise<void> => {
    const done: Promise<void> = (async () => {
      await revokeServerSession(bearer, storedRefresh)
      if (gen === generation) {
        writePendingLogout(false)
        if (shouldDeleteKey) await deleteDPoPKey(sessionKeyName)
      }
    })()
    // cookieFetch waits for any in-flight logout attempt to settle so a racing
    // sign-in never has its new cookie wiped, without failing on logout errors.
    const settled = done.catch(() => undefined)
    signingOut = settled
    void settled.finally(() => {
      if (signingOut === settled) signingOut = null
    })
    return done
  }

  // Best-effort background completion of a pending logout on startup/refresh.
  const drainPendingLogout = async (gen: number): Promise<void> => {
    if (!readPendingLogout()) return
    if (signingOut) {
      await signingOut
      return
    }
    try {
      await runServerLogout(gen, null, storage?.get() ?? null, bindSessions)
    } catch {
      // Keep pendingLogout set so subsequent reloads or retries keep trying.
    }
  }

  const signOut = async (): Promise<void> => {
    const wasLoading = session.status === "loading"
    const bearer = accessToken()
    const hasPending = readPendingLogout()
    const storedRefresh = storage?.get() ?? null
    if (!bearer && !wasLoading && !hasPending) {
      clear("signed_out")
      return
    }
    writePendingLogout(true)
    clear("signed_out")
    const gen = generation
    const shouldDeleteKey = bearer ? boundToken(bearer) : bindSessions
    await runServerLogout(gen, bearer, storedRefresh, shouldDeleteKey)
  }

  // --- OIDC ------------------------------------------------------------------

  // A GET navigation that starts a provider sign-in (no invitation: that is
  // bound by oidcLoginStart, never put in a URL).
  const oidcLoginUrl = (
    provider: string,
    opts: { returnTo?: string; popupNonce?: string } = {}
  ) =>
    url(oidcBaseUrl, `/${segment(provider)}/login`, {
      return_to: safeReturnTo(opts.returnTo),
      ui: opts.popupNonce ? "popup" : undefined,
      popup_nonce: opts.popupNonce,
    })

  // Starts a provider sign-in by POST, binding the invitation to the flow's
  // server-side state, and resolves the provider URL to navigate to. The
  // answer sets the flow's state cookie, so it is credentialed.
  async function oidcLoginStart(
    provider: string,
    opts: {
      returnTo?: string
      inviteCode?: string
      popupNonce?: string
      agreements?: AgreementRef[]
    } = {}
  ): Promise<string> {
    const target = url(baseUrl, `/oidc/${segment(provider)}/login/start`)
    const res = await withServerNonce(nonces, target, async () =>
      cookieFetch(target, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(needsProof(null)
            ? await credentialHeaders("POST", target, null)
            : {}),
        },
        body: JSON.stringify({
          return_to: safeReturnTo(opts.returnTo) ?? undefined,
          invite_code: opts.inviteCode,
          ui: opts.popupNonce ? "popup" : undefined,
          popup_nonce: opts.popupNonce,
          agreements: opts.agreements?.length ? opts.agreements : undefined,
        }),
      })
    )
    if (!res.ok) throw await readAuthKitError(res)
    const start = (await res.json()) as Partial<OIDCStart>
    if (!start.auth_url) throw new Error("AuthKit returned no auth_url")
    return start.auth_url
  }

  // Trades a browser OIDC result's one-time code for its AuthResult.
  const exchangeCode = (code: string) =>
    request<unknown>("POST", "/oidc/exchange", { body: { code }, bearer: null })

  // Full-page provider sign-in; the result lands on the OIDC return path
  // (completeRedirect).
  async function signInWithRedirect(
    provider: string,
    opts: {
      returnTo?: string
      inviteCode?: string
      agreements?: AgreementRef[]
    } = {}
  ): Promise<void> {
    // A bound session starts by POST, whose proof binds it.
    window.location.assign(
      opts.inviteCode || opts.agreements?.length || bindSessions
        ? await oidcLoginStart(provider, opts)
        : oidcLoginUrl(provider, opts)
    )
  }

  // Must be called from a user gesture: the window opens synchronously.
  async function signInWithPopup(
    provider: string,
    opts: {
      returnTo?: string
      inviteCode?: string
      agreements?: AgreementRef[]
      timeoutMs?: number
    } = {}
  ): Promise<PopupResult> {
    const gen = generation
    const nonce = randomNonce()
    const allowedOrigins = new Set([
      window.location.origin,
      new URL(oidcBaseUrl, window.location.href).origin,
    ])
    const target =
      opts.inviteCode || opts.agreements?.length || bindSessions
        ? () => oidcLoginStart(provider, { ...opts, popupNonce: nonce })
        : oidcLoginUrl(provider, { returnTo: opts.returnTo, popupNonce: nonce })
    const waited = await waitForPopup(target, {
      nonce,
      allowedOrigins,
      timeoutMs: opts.timeoutMs ?? 300_000,
    })
    if (!waited.ok) {
      if (waited.reason !== "start_failed") return waited
      const { error } = waited
      const code = error instanceof AuthKitError ? error.code : undefined
      return {
        ok: false,
        reason: "provider_error",
        code: code ?? "oidc_begin_failed",
      }
    }
    const msg = waited.message
    const from = str(msg.provider)
    if (gen !== generation) return { ok: false, reason: "session_changed" }
    const code = str(msg.code)
    if (!code)
      return {
        ok: false,
        reason: "provider_error",
        code: str(msg.error) ?? "unknown_error",
        provider: from,
      }
    try {
      const result = await completeSignIn(() => exchangeCode(code))
      return { ok: true, result, provider: from }
    } catch (err) {
      if (err instanceof AuthSessionChangedError)
        return { ok: false, reason: "session_changed" }
      if (err instanceof AuthKitError)
        return {
          ok: false,
          reason: "provider_error",
          code: err.code,
          provider: from,
        }
      throw err
    }
  }

  // Reads (and, without an argument, scrubs) the page fragment when pick
  // accepts it.
  const takeFragment = (
    hash: string | undefined,
    pick: (params: URLSearchParams) => boolean
  ): URLSearchParams | null => {
    const own = hash === undefined
    const raw = own ? (globalThis.location?.hash ?? "") : hash
    const params = new URLSearchParams(raw.replace(/^#/, ""))
    if (!pick(params)) return null
    if (own && typeof history !== "undefined")
      history.replaceState(
        history.state,
        "",
        `${location.pathname}${location.search}`
      )
    return params
  }

  // A sign-in or link result carries state (or the flow); a step-up
  // return carries neither.
  const isLoginFragment = (p: URLSearchParams) =>
    (p.get("flow") === "link" && p.get("result") === "success") ||
    ((p.has("code") || p.has("error")) && (p.has("state") || p.has("flow")))
  const isStepUpFragment = (p: URLSearchParams) =>
    (p.has("code") || p.has("error")) && !p.has("state") && !p.has("flow")

  // Finishes a provider sign-in or link on the OIDC return path: trades the
  // fragment's one-time code for the AuthResult. Null when the fragment holds
  // none. Without an argument it reads and scrubs window.location.hash.
  async function completeRedirect(
    hash?: string
  ): Promise<RedirectResult | null> {
    const params = takeFragment(hash, isLoginFragment)
    if (!params) return null
    const provider = params.get("provider") ?? undefined
    if (params.get("result") === "success") return { kind: "linked", provider }
    const code = params.get("code")
    if (!code)
      return {
        kind: "error",
        code: params.get("error") ?? "unknown_error",
        flow: params.get("flow") ?? "login",
        provider,
      }
    return {
      kind: "sign_in",
      result: await completeSignIn(() => exchangeCode(code)),
      provider,
    }
  }

  // Finishes an OIDC step-up on its return page (`#code=` or `#error=`):
  // adopts the re-authenticated session. Null when the fragment holds none;
  // throws AuthKitError when the step-up failed.
  async function completeStepUp(hash?: string): Promise<FreshAuth | null> {
    const params = takeFragment(hash, isStepUpFragment)
    if (!params) return null
    const code = params.get("code")
    if (!code) {
      const failed = params.get("error") ?? "unknown_error"
      throw new AuthKitError(0, { type: "", code: failed, message: failed })
    }
    const gen = generation
    const result = toSignInResult(await exchangeCode(code))
    if (result.status !== "complete")
      throw new Error("AuthKit returned no step-up session")
    commit(
      result.token_set,
      gen,
      session.status === "authenticated" ? "refresh" : "login"
    )
    return result.fresh_auth
  }

  // Same-session re-authentication's freshness.
  const freshAuth = (result: SignInResult | null): FreshAuth => {
    if (!result?.fresh_auth) throw new Error("AuthKit returned no fresh_auth")
    return result.fresh_auth
  }

  // --- AuthKit routes ----------------------------------------------------------

  const api = {
    getCapabilities: (signal?: AbortSignal) =>
      request<Capabilities>("GET", "/capabilities", { signal, bearer: null }),

    signInWithPassword: (input: {
      identifier: string
      password: string
      captcha?: boolean
      captchaToken?: string
    }) =>
      completeSignIn(async () => {
        const captcha_token =
          input.captchaToken ??
          (input.captcha ? await captchaToken() : undefined)
        return request("POST", "/password/login", {
          body: {
            identifier: input.identifier,
            password: input.password,
            ...(captcha_token ? { captcha_token } : {}),
          },
          bearer: null,
        })
      }),

    // Signs in with a passkey the browser offers: from a click, or with
    // conditional set while the page waits for the contact field's
    // autofill (WebAuthn conditional mediation; abort it with signal).
    signInWithPasskey: (
      opts: { conditional?: boolean; signal?: AbortSignal } = {}
    ) =>
      completeSignIn(async () => {
        const options = await request<unknown>(
          "POST",
          "/passkeys/login/begin",
          { bearer: null, signal: opts.signal }
        )
        return request("POST", "/passkeys/login/finish", {
          body: await getAssertion(options, opts),
          bearer: null,
        })
      }),

    // Spends a setup link's token (readSetupToken) on the owner account, then
    // signs it in as signInWithPassword does: the owner role makes that
    // sign-in enroll a second factor first.
    completeSetup: (input: {
      token: string
      email: string
      username: string
      password: string
    }) =>
      completeSignIn(() =>
        request("POST", "/setup", {
          bearer: null,
          body: {
            token: input.token,
            email: input.email.trim(),
            username: input.username.trim(),
            password: input.password,
          },
        })
      ),

    // A CodeChallenge (202): a code went to the identifier, and
    // confirmVerification with its challenge finishes the registration.
    register: async (input: {
      identifier: string
      username: string
      password: string
      inviteCode?: string
      agreements?: AgreementRef[]
    }): Promise<SignInResult | CodeChallenge> => {
      const gen = generation
      const { status, body } = await exchange("POST", "/register", {
        bearer: null,
        body: {
          identifier: input.identifier,
          username: input.username?.trim(),
          password: input.password,
          invite_code: input.inviteCode,
          agreements: input.agreements?.length ? input.agreements : undefined,
          captcha_token: await captchaToken(),
        },
      })
      return status === 200 ? signedIn(body, gen) : (body as CodeChallenge)
    },

    // The server answers for the username only; email and phoneNumber are
    // ignored, so it never reveals whether an address has an account.
    checkAvailability: (
      input: { username?: string; email?: string; phoneNumber?: string },
      signal?: AbortSignal
    ) =>
      request<Availability>("GET", "/register/availability", {
        signal,
        bearer: null,
        query: {
          username: input.username?.trim(),
          email: input.email,
          phone_number: input.phoneNumber,
        },
      }),

    // A checked candidate, not a reservation; assignment can still race.
    generateUsername: (signal?: AbortSignal) =>
      request<{ username: string }>("GET", "/usernames/generate", {
        signal,
        bearer: null,
      }).then((value) => value.username),

    checkUsername: (username: string, signal?: AbortSignal) =>
      request<import("./types.ts").AvailabilityField>(
        "GET",
        "/usernames/availability",
        {
          signal,
          bearer: null,
          query: { username: username.trim() },
        }
      ),

    // Always 204: a wrong password leaves the pending registration in place.
    abandonRegistration: (input: { identifier: string; password: string }) =>
      request<void>("POST", "/register/abandon", { body: input, bearer: null }),

    // Sends a code (or link) proving an address; never changes a contact.
    // Its code is confirmed with the challenge it answers.
    requestVerification: (input: { identifier: string }) =>
      request<CodeChallenge>("POST", "/verify/request", {
        body: { identifier: input.identifier },
        bearer: null,
      }),

    // Null (204): a signed-in proof, the session unchanged. Otherwise the
    // sign-in the proof finished (or its next step). A code is checked
    // against the challenge its start answered; identifier, when given, must
    // be the address it went to.
    // A code for the address a password sign-in just parked on carries that
    // sign-in's password proof, so the account keeps its password.
    confirmVerification: async (
      input:
        | { challenge: string; code: string; identifier?: string }
        | { token: string; identifier?: string }
    ): Promise<SignInResult | null> => {
      const gen = generation
      const pending = passwordProof
      const proof =
        pending &&
        (!input.identifier ||
          input.identifier.trim().toLowerCase() ===
            pending.identifier.toLowerCase())
          ? pending.proof
          : undefined
      const { status, body } = await exchange("POST", "/verify/confirm", {
        body: { ...input, password_proof: proof },
      })
      if (proof && passwordProof === pending) passwordProof = null
      return status === 204 ? null : signedIn(body, gen)
    },

    // Sends a code to the new address; confirmVerification with its
    // challenge switches it.
    changeEmail: (email: string) =>
      request<CodeChallenge>("PUT", "/me/email", { body: { email } }),

    changePhone: (phoneNumber: string) =>
      request<CodeChallenge>("PUT", "/me/phone", {
        body: { phone_number: phoneNumber },
      }),

    removePhone: () => request<void>("DELETE", "/me/phone"),

    requestPasswordReset: (identifier: string) =>
      request<void>("POST", "/password/reset/request", {
        body: { identifier },
        bearer: null,
      }),

    confirmPasswordReset: (input: { token: string; newPassword: string }) =>
      request<void>("POST", "/password/reset/confirm", {
        body: { token: input.token, new_password: input.newPassword },
        bearer: null,
      }),

    // Needs a recent sign-in (step-up); ends the other sessions.
    changePassword: (input: { newPassword: string }) =>
      request<void>("PUT", "/me/password", {
        body: { new_password: input.newPassword },
      }),

    verifyTwoFactor: (input: {
      userId: string
      challenge: string
      code: string
      factorId?: string
      backupCode?: boolean
    }) =>
      completeSignIn(() =>
        request("POST", "/2fa/verify", {
          bearer: null,
          body: {
            user_id: input.userId,
            challenge: input.challenge,
            code: input.code,
            factor_id: input.factorId,
            backup_code: input.backupCode,
          },
        })
      ),

    // Resends the pending sign-in's code, or switches it to another factor.
    sendTwoFactorChallenge: async (input: {
      userId: string
      challenge: string
      factorId?: string
    }) => {
      const result = await completeSignIn(() =>
        request("POST", "/2fa/challenge", {
          bearer: null,
          body: {
            user_id: input.userId,
            challenge: input.challenge,
            factor_id: input.factorId,
          },
        })
      )
      if (result.status !== "second_factor_required")
        throw new Error("AuthKit returned no second-factor step")
      return result
    },

    // A new device past the account's limit finishes signing in with the code
    // sent to the account's owner (or goes on to its second factor).
    confirmDeviceVerification: (input: {
      userId: string
      challenge: string
      code: string
    }) =>
      completeSignIn(() =>
        request("POST", "/device-verification/confirm", {
          bearer: null,
          body: {
            user_id: input.userId,
            challenge: input.challenge,
            code: input.code,
          },
        })
      ),

    // Sends the new device's code again, or to the account's other channel.
    sendDeviceVerification: async (input: {
      userId: string
      challenge: string
      channel?: "email" | "sms"
    }) => {
      const result = await completeSignIn(() =>
        request("POST", "/device-verification/send", {
          bearer: null,
          body: {
            user_id: input.userId,
            challenge: input.challenge,
            channel: input.channel,
          },
        })
      )
      if (result.status !== "device_verification_required")
        throw new Error("AuthKit returned no device verification step")
      return result
    },

    // Starts a factor: TOTP answers its secret, email and SMS send a code.
    // An enrollment token (AuthResult enrollment_required) finishes a forced
    // enrollment.
    setupTwoFactor: (
      input: { method: TwoFactorMethod; phoneNumber?: string },
      opts: { enrollmentToken?: TokenSet } = {}
    ) =>
      request<TwoFactorSetup>("POST", "/me/2fa/setup", {
        bearer: opts.enrollmentToken?.access_token,
        body: { method: input.method, phone_number: input.phoneNumber },
      }),

    // Confirms a started factor. Its auth, adopted here, is the session the
    // enrollment finished (enrollment token) or re-verified.
    addTwoFactorFactor: async (
      input: {
        method: TwoFactorMethod
        code: string
        phoneNumber?: string
        makeDefault?: boolean
      },
      opts: { enrollmentToken?: TokenSet } = {}
    ): Promise<TwoFactorEnrolled> => {
      const gen = generation
      const created = await request<TwoFactorFactorCreated>(
        "POST",
        "/me/2fa/factors",
        {
          bearer: opts.enrollmentToken?.access_token,
          body: {
            method: input.method,
            code: input.code,
            phone_number: input.phoneNumber,
            default: input.makeDefault,
          },
        }
      )
      const auth = created.auth ? toSignInResult(created.auth) : null
      if (auth?.status === "complete") {
        commit(
          auth.token_set,
          gen,
          opts.enrollmentToken ? "login" : "refresh",
          auth.created
        )
      } else if (auth && gen !== generation) {
        throw new AuthSessionChangedError()
      }
      return { ...created, auth }
    },

    setDefaultTwoFactorFactor: (factorId: string) =>
      request<TwoFactorFactor>(
        "PATCH",
        `/me/2fa/factors/${segment(factorId)}`,
        {
          body: { default: true },
        }
      ),

    removeTwoFactorFactor: (factorId: string) =>
      request<void>("DELETE", `/me/2fa/factors/${segment(factorId)}`),

    // Removes every factor and backup code.
    disableTwoFactor: () => request<void>("DELETE", "/me/2fa"),

    regenerateBackupCodes: () =>
      request<BackupCodes>("POST", "/me/2fa/backup-codes").then(
        (r) => r.backup_codes
      ),

    // Freshness, the step-up methods on offer and the second factors.
    getSecurity: (signal?: AbortSignal) =>
      request<UserSecurity>("GET", "/me/security", { signal }),

    stepUpWithPassword: (password: string) =>
      sameSession(() =>
        request("POST", "/me/step-up/password", { body: { password } })
      ).then(freshAuth),

    // Sends an email or SMS step-up code to a factor (the default one when
    // factorId is omitted); TOTP needs none.
    sendStepUpCode: (input: { factorId?: string } = {}) =>
      request<void>("POST", "/me/step-up/2fa/send", {
        body: { factor_id: input.factorId },
      }),

    stepUpWithTwoFactor: (input: {
      code: string
      factorId?: string
      backupCode?: boolean
    }) =>
      sameSession(() =>
        request("POST", "/me/step-up/2fa", {
          body: {
            code: input.code,
            factor_id: input.factorId,
            backup_code: input.backupCode,
          },
        })
      ).then(freshAuth),

    // Sends a step-up code to the account's proven email or phone.
    sendContactStepUpCode: (channel: "email" | "sms") =>
      request<void>("POST", "/me/step-up/code/send", { body: { channel } }),

    stepUpWithContactCode: (code: string) =>
      sameSession(() =>
        request("POST", "/me/step-up/code", { body: { code } })
      ).then(freshAuth),

    // Re-authenticates with one of the account's passkeys (call from a click).
    stepUpWithPasskey: () =>
      sameSession(async () => {
        const options = await request<unknown>(
          "POST",
          "/me/step-up/passkey/begin"
        )
        return request("POST", "/me/step-up/passkey", {
          body: await getAssertion(options),
        })
      }).then(freshAuth),

    // Re-authenticates with the linked wallet's signed SIWS output over
    // /me/step-up/solana/challenge (@openrails/auth-ui/solana signs it).
    stepUpWithSolana: (output: SolanaSignInOutput) =>
      sameSession(() =>
        request("POST", "/me/step-up/solana", { body: { output } })
      ).then(freshAuth),

    // The provider URL; AuthKit returns to returnTo#code= (completeStepUp).
    startOidcStepUp: (provider: string, returnTo: string) =>
      request<OIDCStart>("POST", `/oidc/${segment(provider)}/step-up/start`, {
        body: { return_to: safeReturnTo(returnTo) ?? "/" },
      }).then((r) => r.auth_url),

    // The provider URL; completion lands as #flow=link&result=success.
    startProviderLink: (provider: string) =>
      request<OIDCStart>("POST", `/oidc/${segment(provider)}/link/start`, {
        body: {},
      }).then((r) => r.auth_url),

    unlinkProvider: (provider: string) =>
      request<void>("DELETE", `/me/providers/${segment(provider)}`),

    listSessions: (signal?: AbortSignal) =>
      request<ListPage<Session>>("GET", "/me/sessions", { signal }).then(
        (r) => r.data
      ),

    revokeSessions: async (sessionIds: readonly string[]) => {
      await Promise.all(
        sessionIds.map((id) =>
          request<void>("DELETE", `/me/sessions/${segment(id)}`)
        )
      )
    },

    // Every session but this one.
    revokeOtherSessions: () => request<void>("DELETE", "/me/sessions"),

    listSessionEvents: (
      input: { kind?: string[]; cursor?: string; limit?: number } = {},
      signal?: AbortSignal
    ) =>
      request<ListPage<SessionEvent>>("GET", "/me/session-events", {
        signal,
        query: {
          kind: input.kind?.join(","),
          cursor: input.cursor,
          limit: input.limit,
        },
      }),

    // The caller owns cursor persistence. This starts no polling or delivery
    // worker; every call independently rechecks the current permission.
    listEvents: (
      input: {
        after?: string
        limit?: number
        types?: readonly string[]
        authority?: boolean
      } = {},
      signal?: AbortSignal
    ) =>
      request<EventPage>("GET", "/events", {
        signal,
        query: {
          after: input.after,
          limit: input.limit,
          type: input.types,
          authority: input.authority,
        },
      }),

    // Optional self-service tokens; these calls never create an interactive
    // sign-in or enable the feature on the server.
    listPersonalAccessTokens: (
      input: { cursor?: string; limit?: number } = {},
      signal?: AbortSignal
    ) =>
      request<ListPage<PersonalAccessToken>>(
        "GET",
        "/me/personal-access-tokens",
        { signal, query: input }
      ),

    createPersonalAccessToken: (input: {
      name: string
      group_id: string
      permissions: string[]
      expires_at?: string | null
    }) =>
      request<PersonalAccessTokenCreated>(
        "POST",
        "/me/personal-access-tokens",
        {
          body: {
            name: input.name,
            group_id: input.group_id,
            permissions: input.permissions,
            expires_at: input.expires_at ?? null,
          },
        }
      ),

    revokePersonalAccessToken: (id: string) =>
      request<void>("DELETE", `/me/personal-access-tokens/${segment(id)}`),

    // Passkeys and device keys.
    listSignInKeys: (signal?: AbortSignal) =>
      request<ListPage<SignInKey>>("GET", "/me/sign-in-keys", {
        signal,
      }).then((r) => r.data),

    renameSignInKey: (id: string, label: string) =>
      request<SignInKey>("PATCH", `/me/sign-in-keys/${segment(id)}`, {
        body: { label },
      }),

    revokeSignInKey: (id: string) =>
      request<void>("DELETE", `/me/sign-in-keys/${segment(id)}`),

    // A mandatory MFA upgrade has only a nonce-bound enrollment token. The
    // server commits the verified key and full session atomically.
    enrollPasskey: async (enrollmentToken: TokenSet): Promise<SignInResult> => {
      const gen = generation
      const options = await request<unknown>(
        "POST",
        "/me/passkeys/enroll/begin",
        {
          bearer: enrollmentToken.access_token,
        }
      )
      if (gen !== generation) throw new AuthSessionChangedError()
      const credential = await navigator.credentials.create({
        publicKey: creationOptions(options),
      })
      if (gen !== generation) throw new AuthSessionChangedError()
      if (!(credential instanceof PublicKeyCredential))
        throw new Error("the browser created no passkey")
      const result = toSignInResult(
        await request<AuthResult>("POST", "/me/passkeys/enroll/finish", {
          bearer: enrollmentToken.access_token,
          body: registrationBody(credential),
        })
      )
      if (result.status === "complete")
        commit(result.token_set, gen, "login", result.created)
      else if (gen !== generation) throw new AuthSessionChangedError()
      return result
    },

    // Creates a passkey in a top-level window on this origin (call from a
    // click), for a cross-origin iframe whose browser refuses to create one
    // in the frame (Safari): the frame's session begins and finishes it.
    registerPasskeyInWindow: async (
      labels: PasskeyWindowLabels
    ): Promise<SignInKey> => {
      const credential = await createInWindow(
        url(baseUrl, "/passkeys/window"),
        async () =>
          creationOptions(
            await request<unknown>("POST", "/me/passkeys/register/begin")
          ),
        labels
      )
      return request<SignInKey>("POST", "/me/passkeys/register/finish", {
        body: windowRegistrationBody(credential),
      })
    },

    // Creates a passkey with the browser's authenticator (call from a click).
    registerPasskey: async (): Promise<SignInKey> => {
      const options = await request<unknown>(
        "POST",
        "/me/passkeys/register/begin"
      )
      const credential = await navigator.credentials.create({
        publicKey: creationOptions(options),
      })
      if (!(credential instanceof PublicKeyCredential))
        throw new Error("the browser created no passkey")
      return request<SignInKey>("POST", "/me/passkeys/register/finish", {
        body: registrationBody(credential),
      })
    },

    // null when the session changed while the profile was in flight.
    getMe: async (signal?: AbortSignal): Promise<UserProfile | null> => {
      const gen = generation
      const profile = await request<UserProfile>("GET", "/me", { signal })
      if (
        gen !== generation ||
        session.status !== "authenticated" ||
        profile.id !== session.userId
      )
        return null
      return profile
    },

    updateProfile: async (input: {
      username?: string
      preferredLanguage?: string
      // Bind a deferred change (e.g. guest settings) to its intended account.
      expectedUserId?: string
    }) => {
      const profile = await request<UserProfile>("PATCH", "/me", {
        expectedUserId: input.expectedUserId,
        body: {
          username: input.username?.trim(),
          preferred_language: input.preferredLanguage,
        },
      })
      rememberUsername(profile.id, profile.username)
      return profile
    },

    // The caller's role and concrete permissions in one group; the root
    // group by default.
    getPermissions: (
      input: { groupId?: string; direct?: boolean } = {},
      signal?: AbortSignal
    ) =>
      request<PermissionSet>("GET", "/me/permissions", {
        signal,
        query: { group_id: input.groupId, direct: input.direct },
      }),

    // The caller's role and concrete permissions in up to 20 groups at once.
    getPermissionsBatch: async (
      groupIds: readonly string[],
      opts: { direct?: boolean; signal?: AbortSignal } = {}
    ): Promise<{ groups: Record<string, PermissionSet> }> =>
      groupIds.length === 0
        ? { groups: {} }
        : request<{ groups: Record<string, PermissionSet> }>(
            "GET",
            "/me/permissions/batch",
            {
              signal: opts.signal,
              query: { group_id: groupIds, direct: opts.direct },
            }
          ),

    // Public profiles, signed in or not: in request order, at most 100;
    // unknown ids are absent and deleted accounts are tombstones.
    getUsers: async (
      ids: readonly string[],
      signal?: AbortSignal
    ): Promise<PublicUser[]> =>
      ids.length === 0
        ? []
        : (
            await request<ListPage<PublicUser>>("GET", "/users", {
              signal,
              bearer: null,
              query: { ids: ids.join(",") },
            })
          ).data,

    // A public profile by username or a former one; null when nobody holds it.
    getUserByUsername: async (
      username: string,
      signal?: AbortSignal
    ): Promise<PublicUser | null> =>
      (
        await request<ListPage<PublicUser>>("GET", "/users", {
          signal,
          bearer: null,
          query: { username: username.trim() },
        })
      ).data[0] ?? null,

    redeemInvitation: (code: string) =>
      request<Membership>("POST", "/invitations/redeem", { body: { code } }),

    // Needs a recent sign-in (step_up_required otherwise); the session ends.
    // The DPoP key is kept so the caller can still read its tombstone with the
    // existing token (AK-UI-07).
    deleteAccount: async () => {
      await request<void>("DELETE", "/me")
      clear("signed_out")
    },

    // The authorization server's sign-in requests (the page at
    // Frontend.AuthorizePath, ?authorization=<id>): read one, approve it
    // with this session, or decline it.
    getOAuthAuthorization: (id: string, signal?: AbortSignal) =>
      request<OAuthAuthorizationRequest>(
        "GET",
        `/oauth2/authorizations/${segment(id)}`,
        { signal, bearer: null }
      ),
    // consent answers a group client's consent_required: the user allowed
    // the scopes the consent screen showed.
    approveOAuthAuthorization: (id: string, opts: { consent?: boolean } = {}) =>
      request<OAuthAuthorizationResult>(
        "POST",
        `/oauth2/authorizations/${segment(id)}/approve`,
        opts.consent ? { body: { consent: true } } : {}
      ),
    declineOAuthAuthorization: (
      id: string,
      error:
        | "access_denied"
        | "login_required"
        | "interaction_required"
        | "consent_required"
    ) =>
      request<OAuthAuthorizationResult>(
        "POST",
        `/oauth2/authorizations/${segment(id)}/decline`,
        { body: { error }, bearer: null }
      ),

    // Restores a soft-deleted account and goes on with the sign-in that
    // reached it. Null: it is back, and the user signs in again.
    confirmAccountRecovery: async (
      token: string
    ): Promise<SignInResult | null> => {
      const gen = generation
      const { status, body } = await exchange(
        "POST",
        "/account/recovery/confirm",
        { body: { token }, bearer: null }
      )
      return status === 204 ? null : signedIn(body, gen)
    },

    // Its code is confirmed with the challenge it answers.
    startPasswordless: async (input: {
      identifier: string
      mode?: string
      returnTo?: string
      preferredLanguage?: string
      inviteCode?: string
    }) =>
      request<CodeChallenge>("POST", "/passwordless/start", {
        bearer: null,
        body: {
          identifier: input.identifier,
          mode: input.mode,
          return_to: safeReturnTo(input.returnTo) ?? undefined,
          preferred_language: input.preferredLanguage,
          invite_code: input.inviteCode,
          captcha_token: await captchaToken(),
        },
      }),

    // Registers a mounted bot-challenge widget's token source (<Captcha>);
    // the returned function removes it.
    addCaptcha: (source: () => Promise<string>): (() => void) => {
      captchas.push(source)
      return () => {
        const i = captchas.lastIndexOf(source)
        if (i >= 0) captchas.splice(i, 1)
      }
    },

    // A code for a new contact answers agreement_required until it carries
    // the sign-up's agreements; the code stays good for that retry.
    confirmPasswordless: (
      input: (
        | { challenge: string; code: string; identifier?: string }
        | { token: string; identifier?: string }
      ) & { agreements?: AgreementRef[] }
    ) =>
      completeSignIn(() =>
        request("POST", "/passwordless/confirm", {
          body: {
            ...input,
            agreements: input.agreements?.length ? input.agreements : undefined,
          },
          bearer: null,
        })
      ),

    // The group OAuth clients the user connected (consented to).
    getOAuthConsents: (signal?: AbortSignal) =>
      request<ListPage<OAuthConsent>>("GET", "/me/oauth-consents", { signal }),

    // Disconnects one: its refresh tokens end and it hears of it.
    revokeOAuthConsent: (clientId: string) =>
      request<void>("DELETE", `/me/oauth-consents/${segment(clientId)}`),

    // The documents the user accepted, and those due now.
    getAgreements: () => request<UserAgreements>("GET", "/me/agreements"),

    // Accepts documents at their current versions.
    acceptAgreements: (agreements: AgreementRef[]) =>
      request<UserAgreements>("POST", "/me/agreements", {
        body: { agreements },
      }),

    // Links a Solana wallet from its signed SIWS output.
    linkSolanaWallet: (output: SolanaSignInOutput) =>
      request<SolanaLinkedAccount>("PUT", "/me/solana-wallet", {
        body: { output },
      }),
  }

  const noResources = (): never => {
    throw new Error(
      "auth-ui: resource tokens need createAuthClient({ resourceTokens: { clientId } })"
    )
  }

  return {
    ...api,
    // An access token for another service's API (RFC 8693 token exchange of
    // this session, DPoP-bound), cached in memory until shortly before it
    // expires.
    getResourceToken: (r: ResourceRequest): Promise<ResourceToken> =>
      resources ? resources.getResourceToken(r) : noResources(),
    // fetch for another service's API with its access token and a DPoP proof.
    resourceFetch: (
      input: string | URL,
      init: RequestInit & ResourceRequest
    ): Promise<Response> =>
      resources ? resources.resourceFetch(input, init) : noResources(),
    subscribe(listener: Listener): () => void {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    // First sign-in of a server-confirmed new account, including provider,
    // wallet and MFA continuations. Not replayed on restore or refresh.
    // The authenticated snapshot is installed before this runs; ordinary
    // session subscribers run afterward so hosts can stage guest data first.
    onRegistered(listener: (event: RegistrationEvent) => void): () => void {
      registrationListeners.add(listener)
      return () => registrationListeners.delete(listener)
    },
    getSnapshot: (): AuthSession => session,
    getAccessToken: accessToken,
    start,
    refresh,
    signOut,
    request,
    authFetch,
    ready,
    rememberUsername,
    onContactProofRequired,
    completeSignIn,
    oidcLoginUrl,
    oidcLoginStart,
    signInWithRedirect,
    signInWithPopup,
    completeRedirect,
    completeStepUp,
  }
}

// #status=ready&channel=…&token=… on verification, reset and passwordless links.
// The token of a setup link Start logged (Frontend.SetupPath#token=).
export function readSetupToken(hash: string): string | null {
  return new URLSearchParams(hash.replace(/^#/, "")).get("token")
}

// An invitation from its link (Frontend.InvitePath): an email invitation's
// #invite_code= or an invite link's #link_code=. Either code signs its holder
// up, or an account signed in accepts it.
export type InvitationLink = { code: string; kind: "email" | "link" }

export function readInvitation(hash: string): InvitationLink | null {
  const params = new URLSearchParams(hash.replace(/^#/, ""))
  const invite = params.get("invite_code")
  if (invite) return { code: invite, kind: "email" }
  const code = params.get("link_code")
  return code ? { code, kind: "link" } : null
}

export function readLinkFragment(hash: string): LinkFragment | null {
  const params = new URLSearchParams(hash.replace(/^#/, ""))
  const token = params.get("token")
  if (!token) return null
  return {
    status: params.get("status") ?? "",
    channel: params.get("channel") ?? "",
    token,
    returnTo: safeReturnTo(params.get("return_to")) ?? undefined,
  }
}

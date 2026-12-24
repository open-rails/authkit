// RFC 9449 DPoP for browser clients: a non-extractable ES256 key kept in
// IndexedDB (memory when unavailable), proofs, and fetch with the server
// nonce handshake.

import { idbAdd, idbDelete, idbExists, idbGet } from "./idb.ts"

const STORE = "dpop-keys"

export type DPoPKey = {
  // RFC 7638 thumbprint: a bound token's cnf.jkt.
  thumbprint: string
  // A single-use proof for method and url (its query and fragment dropped);
  // accessToken is the token it accompanies, absent at a token endpoint.
  proof(
    method: string,
    url: string | URL,
    opts?: { accessToken?: string; nonce?: string }
  ): Promise<string>
}

export const b64url = (bytes: ArrayBuffer | Uint8Array): string => {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let bin = ""
  for (const b of arr) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}
export const utf8 = (s: string) => new TextEncoder().encode(s)

const memory = new Map<string, Promise<CryptoKeyPair>>()

// The key pair named name: loaded from IndexedDB, else generated (private
// key non-extractable) and stored. Concurrent tabs converge on one pair.
export function loadDPoPKey(name: string): Promise<DPoPKey> {
  let pair = memory.get(name)
  if (!pair) {
    pair = loadPair(name)
    memory.set(name, pair)
    pair.catch(() => memory.delete(name))
  }
  return pair.then(dpopKey)
}

// Whether this browser holds the key named name, without making one.
export async function hasDPoPKey(name: string): Promise<boolean> {
  if (memory.has(name)) return true
  if (!(await idbExists())) return false
  const found = await idbGet<CryptoKeyPair>(STORE, name).catch(() => null)
  if (!found?.privateKey || !found.publicKey) return false
  if (!memory.has(name)) memory.set(name, Promise.resolve(found))
  return true
}

// Takes the stored key over this page's: another tab may have replaced it, as
// after the site's data was cleared. With none stored, this page keeps its own.
export async function adoptStoredDPoPKey(name: string): Promise<void> {
  const found = await idbGet<CryptoKeyPair>(STORE, name).catch(() => null)
  if (found?.privateKey && found.publicKey)
    memory.set(name, Promise.resolve(found))
}

// Forgets the key named name (sign-out): tokens bound to it become useless.
export async function deleteDPoPKey(name: string): Promise<void> {
  memory.delete(name)
  await idbDelete(STORE, name).catch(() => undefined)
}

async function loadPair(name: string): Promise<CryptoKeyPair> {
  const found = await idbGet<CryptoKeyPair>(STORE, name).catch(() => null)
  if (found?.privateKey && found.publicKey) return found
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  )
  try {
    await idbAdd(STORE, name, pair)
    return pair
  } catch {
    // another tab stored one first (or no IndexedDB: memory only)
    const won = await idbGet<CryptoKeyPair>(STORE, name).catch(() => null)
    return won?.privateKey ? won : pair
  }
}

async function dpopKey(pair: CryptoKeyPair): Promise<DPoPKey> {
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey)
  const pub = { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! }
  const thumbprint = b64url(
    await crypto.subtle.digest(
      "SHA-256",
      utf8(`{"crv":"P-256","kty":"EC","x":"${pub.x}","y":"${pub.y}"}`)
    )
  )
  return {
    thumbprint,
    async proof(method, url, opts = {}) {
      const target = new URL(String(url), globalThis.location?.href)
      target.search = ""
      target.hash = ""
      const jti = new Uint8Array(16)
      crypto.getRandomValues(jti)
      const claims: Record<string, unknown> = {
        jti: b64url(jti),
        htm: method.toUpperCase(),
        htu: target.toString(),
        iat: Math.floor(Date.now() / 1000),
      }
      if (opts.accessToken)
        claims.ath = b64url(
          await crypto.subtle.digest("SHA-256", utf8(opts.accessToken))
        )
      if (opts.nonce) claims.nonce = opts.nonce
      const header = { typ: "dpop+jwt", alg: "ES256", jwk: pub }
      const input = `${b64url(utf8(JSON.stringify(header)))}.${b64url(utf8(JSON.stringify(claims)))}`
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        pair.privateKey,
        utf8(input)
      )
      return `${input}.${b64url(sig)}`
    },
  }
}

// Server nonces (RFC 9449 §8, §9), per origin, as servers last sent them.
export type DPoPNonces = Map<string, string>

const originOf = (url: string | URL) =>
  new URL(String(url), globalThis.location?.href).origin

// The nonce a proof to url carries: the one its origin last sent.
export const nonceFor = (nonces: DPoPNonces, url: string | URL) =>
  nonces.get(originOf(url))

// Safe HTTP methods (RFC 9110 §9.2.1): retrying a transient
// invalid_dpop_proof once with a fresh proof (e.g. after a transport or proxy
// retry of a GET on a reset keep-alive connection spent the first jti) cannot
// double-execute a mutation.
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"])

// Sends a request to url with send, which signs a fresh proof carrying
// nonceFor(nonces, url) each time. Every DPoP-Nonce an answer carries is
// remembered for url's origin; a use_dpop_nonce refusal is sent once more with
// the new nonce, and on a safe method a 401 invalid_dpop_proof is sent once
// more with a fresh proof.
export async function withServerNonce(
  nonces: DPoPNonces,
  url: string | URL,
  send: () => Promise<Response>,
  method?: string
): Promise<Response> {
  const origin = originOf(url)
  const safe = method ? SAFE_METHODS.has(method.toUpperCase()) : false
  let retriedNonce = false
  let retriedProof = false
  for (;;) {
    const res = await send()
    const nonce = res.headers.get("DPoP-Nonce")
    if (nonce) nonces.set(origin, nonce)
    if (!retriedNonce && nonce && (await asksForNonce(res))) {
      retriedNonce = true
      continue
    }
    if (!retriedProof && safe && asksForFreshProof(res)) {
      retriedProof = true
      continue
    }
    return res
  }
}

// fetch with a DPoP proof (and, with accessToken, the DPoP Authorization
// header), with the server's nonces (withServerNonce). The body must be
// replayable (not a stream).
export function dpopFetch(
  doFetch: typeof fetch,
  key: DPoPKey,
  nonces: DPoPNonces,
  input: string | URL,
  init: RequestInit = {},
  accessToken?: string
): Promise<Response> {
  const url = new URL(String(input), globalThis.location?.href)
  const method = (init.method ?? "GET").toUpperCase()
  return withServerNonce(
    nonces,
    url,
    async () => {
      const headers = new Headers(init.headers)
      headers.set(
        "DPoP",
        await key.proof(method, url, {
          accessToken,
          nonce: nonceFor(nonces, url),
        })
      )
      if (accessToken) headers.set("Authorization", `DPoP ${accessToken}`)
      return doFetch(url, { ...init, method, headers })
    },
    method
  )
}

const asksForFreshProof = (res: Response): boolean =>
  res.status === 401 &&
  /error="invalid_dpop_proof"/.test(res.headers.get("WWW-Authenticate") ?? "")

// A resource server (and AuthKit's own API) answers 401 with
// WWW-Authenticate; a token endpoint answers 400 {"error": "use_dpop_nonce"}.
async function asksForNonce(res: Response): Promise<boolean> {
  if (/error="use_dpop_nonce"/.test(res.headers.get("WWW-Authenticate") ?? ""))
    return true
  if (res.status !== 400) return false
  try {
    const body = (await res.clone().json()) as { error?: unknown }
    return body?.error === "use_dpop_nonce"
  } catch {
    return false
  }
}

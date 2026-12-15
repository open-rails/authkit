import assert from "node:assert/strict"
import test from "node:test"
import { createAuthClient } from "../src/client/client.ts"
import { AuthKitError } from "../src/client/errors.ts"

const BASE_URL = "https://app.example/auth/v1"
const PENDING_KEY = `authkit:session:${BASE_URL}:pending-logout`

function makeJwt(claims) {
  const header = Buffer.from(
    JSON.stringify({ alg: "ES256", typ: "JWT" })
  ).toString("base64url")
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url")
  return `${header}.${payload}.sig`
}

function createMemoryStorage() {
  const data = new Map()
  return {
    get length() {
      return data.size
    },
    clear() {
      data.clear()
    },
    getItem(key) {
      return data.has(key) ? data.get(key) : null
    },
    key(index) {
      return [...data.keys()][index] ?? null
    },
    removeItem(key) {
      data.delete(key)
    },
    setItem(key, value) {
      data.set(key, String(value))
    },
  }
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

test("failed signOut (503) rejects, persists pending logout, and reload revokes instead of restoring", async () => {
  const storage = createMemoryStorage()
  let cookieAlive = true
  let failLogout = true
  const token1 = makeJwt({ sub: "user-1", iat: 1000, exp: 1900 })
  const token2 = makeJwt({ sub: "user-1", iat: 1100, exp: 2000 })

  const fetchMock = async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"

    if (method === "POST" && url.endsWith("/password/login")) {
      cookieAlive = true
      return jsonResponse({
        status: "complete",
        token_set: { access_token: token1, expires_in: 900 },
      })
    }
    if (method === "POST" && url.endsWith("/token")) {
      if (!cookieAlive) {
        return jsonResponse(
          { error: { code: "no_session", message: "No session" } },
          401
        )
      }
      return jsonResponse({
        status: "complete",
        token_set: { access_token: token2, expires_in: 900 },
      })
    }
    if (method === "DELETE" && url.endsWith("/logout")) {
      if (failLogout) {
        return jsonResponse(
          { error: { code: "service_unavailable", message: "Temporarily down" } },
          503
        )
      }
      cookieAlive = false
      return new Response(null, { status: 204 })
    }
    throw new Error(`unexpected ${method} ${url}`)
  }

  const client1 = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  await client1.signInWithPassword({
    identifier: "a@example.com",
    password: "secret",
  })
  assert.equal(client1.getSnapshot().status, "authenticated")

  // Logout fails with 503: local session clears, pending logout persists, signOut rejects.
  await assert.rejects(
    () => client1.signOut(),
    (err) => err instanceof AuthKitError && err.status === 503
  )
  assert.deepEqual(client1.getSnapshot(), {
    status: "anonymous",
    reason: "signed_out",
    continuation: null,
  })
  assert.equal(cookieAlive, true)
  assert.equal(storage.getItem(PENDING_KEY), "1")

  // Reload while server is STILL returning 503: must stay anonymous and keep pending logout set.
  const clientStillDown = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  const stopDown = clientStillDown.start()
  try {
    assert.equal(await clientStillDown.refresh(), false)
    assert.equal(clientStillDown.getSnapshot().status, "anonymous")
    assert.equal(cookieAlive, true)
    assert.equal(storage.getItem(PENDING_KEY), "1")
  } finally {
    stopDown()
  }

  // Connectivity returns; a fresh client (reload) MUST NOT restore user-1,
  // and MUST complete server revocation in the background.
  failLogout = false
  const events = []
  const client2 = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  client2.subscribe(() => events.push(client2.getSnapshot().status))
  assert.deepEqual(client2.getSnapshot(), {
    status: "anonymous",
    reason: "signed_out",
    continuation: null,
  })

  const stop = client2.start()
  try {
    const refreshed = await client2.refresh()
    assert.equal(refreshed, false)
    assert.equal(client2.getSnapshot().status, "anonymous")
    assert.equal(events.includes("authenticated"), false)
    assert.equal(cookieAlive, false)
    assert.equal(storage.getItem(PENDING_KEY), null)
  } finally {
    stop()
  }

  // Subsequent reload has neither cookie nor pending logout and stays anonymous.
  const client3 = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  const stop3 = client3.start()
  try {
    await client3.ready()
    assert.equal(client3.getSnapshot().status, "anonymous")
  } finally {
    stop3()
  }
})

test("failed signOut (network error) rejects and retry via signOut() completes revocation", async () => {
  const storage = createMemoryStorage()
  let cookieAlive = true
  let offline = true
  const token1 = makeJwt({ sub: "user-2", iat: 1000, exp: 1900 })
  const token2 = makeJwt({ sub: "user-2", iat: 1100, exp: 2000 })

  const fetchMock = async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"

    if (method === "POST" && url.endsWith("/password/login")) {
      cookieAlive = true
      return jsonResponse({
        status: "complete",
        token_set: { access_token: token1, expires_in: 900 },
      })
    }
    if (offline) throw new TypeError("Failed to fetch")
    if (method === "POST" && url.endsWith("/token")) {
      return jsonResponse({
        status: "complete",
        token_set: { access_token: token2, expires_in: 900 },
      })
    }
    if (method === "DELETE" && url.endsWith("/logout")) {
      cookieAlive = false
      return new Response(null, { status: 204 })
    }
    throw new Error(`unexpected ${method} ${url}`)
  }

  const client = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  await client.signInWithPassword({
    identifier: "b@example.com",
    password: "secret",
  })

  await assert.rejects(() => client.signOut(), TypeError)
  assert.equal(cookieAlive, true)
  assert.equal(storage.getItem(PENDING_KEY), "1")

  // Retrying signOut() once online completes revocation even though local session is already anonymous.
  offline = false
  await client.signOut()
  assert.equal(cookieAlive, false)
  assert.equal(storage.getItem(PENDING_KEY), null)
  assert.equal(client.getSnapshot().status, "anonymous")
})

test("signOut with expired access token (401) silently exchanges refresh cookie to complete logout", async () => {
  const storage = createMemoryStorage()
  let cookieAlive = true
  const expiredToken = makeJwt({ sub: "user-3", iat: 1000, exp: 1100 })
  const freshToken = makeJwt({ sub: "user-3", iat: 1200, exp: 2100 })
  const seenAuth = []

  const fetchMock = async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"
    const authHeader =
      init?.headers && typeof init.headers === "object"
        ? init.headers.Authorization
        : undefined

    if (method === "POST" && url.endsWith("/password/login")) {
      cookieAlive = true
      return jsonResponse({
        status: "complete",
        token_set: { access_token: expiredToken, expires_in: 900 },
      })
    }
    if (method === "DELETE" && url.endsWith("/logout")) {
      seenAuth.push(authHeader)
      if (authHeader === `Bearer ${expiredToken}`) {
        return jsonResponse(
          { error: { code: "token_expired", message: "Expired" } },
          401
        )
      }
      if (authHeader === `Bearer ${freshToken}`) {
        cookieAlive = false
        return new Response(null, { status: 204 })
      }
      return jsonResponse({ error: { code: "unauthenticated" } }, 401)
    }
    if (method === "POST" && url.endsWith("/token")) {
      return jsonResponse({
        status: "complete",
        token_set: { access_token: freshToken, expires_in: 900 },
      })
    }
    throw new Error(`unexpected ${method} ${url}`)
  }

  const client = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  await client.signInWithPassword({
    identifier: "c@example.com",
    password: "secret",
  })

  const snapshots = []
  client.subscribe(() => snapshots.push(client.getSnapshot().status))

  await client.signOut()
  assert.equal(cookieAlive, false)
  assert.deepEqual(seenAuth, [
    `Bearer ${expiredToken}`,
    `Bearer ${freshToken}`,
  ])
  assert.deepEqual(snapshots, ["anonymous"])
  assert.equal(storage.getItem(PENDING_KEY), null)
})

test("explicit new sign-in after a failed logout clears pending logout and restores normally", async () => {
  const storage = createMemoryStorage()
  let cookieUser = "user-old"
  let failLogout = true
  const oldToken = makeJwt({ sub: "user-old", iat: 1000, exp: 1900 })
  const newToken = makeJwt({ sub: "user-new", iat: 1200, exp: 2100 })

  const fetchMock = async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"

    if (method === "POST" && url.endsWith("/password/login")) {
      const body = JSON.parse(String(init?.body ?? "{}"))
      if (body.identifier === "old@example.com") {
        cookieUser = "user-old"
        return jsonResponse({
          status: "complete",
          token_set: { access_token: oldToken, expires_in: 900 },
        })
      }
      cookieUser = "user-new"
      return jsonResponse({
        status: "complete",
        token_set: { access_token: newToken, expires_in: 900 },
      })
    }
    if (method === "DELETE" && url.endsWith("/logout")) {
      if (failLogout) {
        return jsonResponse({ error: { code: "service_unavailable" } }, 503)
      }
      cookieUser = null
      return new Response(null, { status: 204 })
    }
    if (method === "POST" && url.endsWith("/token")) {
      if (!cookieUser) {
        return jsonResponse({ error: { code: "no_session" } }, 401)
      }
      const tok = cookieUser === "user-new" ? newToken : oldToken
      return jsonResponse({
        status: "complete",
        token_set: { access_token: tok, expires_in: 900 },
      })
    }
    throw new Error(`unexpected ${method} ${url}`)
  }

  const client1 = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  await client1.signInWithPassword({
    identifier: "old@example.com",
    password: "secret",
  })
  await assert.rejects(() => client1.signOut(), AuthKitError)
  assert.equal(storage.getItem(PENDING_KEY), "1")

  // Explicitly sign in as a new account.
  failLogout = false
  await client1.signInWithPassword({
    identifier: "new@example.com",
    password: "secret",
  })
  assert.equal(storage.getItem(PENDING_KEY), null)
  assert.equal(client1.getSnapshot().status, "authenticated")
  assert.equal(client1.getSnapshot().userId, "user-new")

  // Reloading restores user-new cleanly.
  const client2 = createAuthClient({
    baseUrl: BASE_URL,
    dpop: false,
    sessionHint: { storage },
    fetch: fetchMock,
  })
  const stop = client2.start()
  try {
    await client2.ready()
    assert.equal(client2.getSnapshot().status, "authenticated")
    assert.equal(client2.getSnapshot().userId, "user-new")
  } finally {
    stop()
  }
})

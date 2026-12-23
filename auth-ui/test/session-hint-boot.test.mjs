import assert from "node:assert/strict"
import test from "node:test"
import { createAuthClient } from "../src/client/client.ts"
import {
  clearSessionHintCookie,
  hasSessionHintCookie,
  isSameOriginUrl,
} from "../src/client/sessionHintCookie.ts"

function makeJwt(claims) {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url")
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url")
  return `${header}.${payload}.sig`
}

// Minimal in-memory cookie jar mirroring document.cookie get/set semantics.
function createBrowserEnv(href, initialCookies = {}) {
  const url = new URL(href)
  const jar = new Map(Object.entries(initialCookies))
  const doc = {
    get cookie() {
      return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ")
    },
    set cookie(raw) {
      const parts = String(raw).split(";").map((s) => s.trim())
      const [pair, ...attrs] = parts
      const eq = pair.indexOf("=")
      if (eq === -1) return
      const name = pair.slice(0, eq).trim()
      const value = pair.slice(eq + 1).trim()
      const expired = attrs.some((a) => /^max-age\s*=\s*-?\d+$/i.test(a) && Number(a.split("=")[1]) <= 0)
      if (expired) jar.delete(name)
      else jar.set(name, value)
    },
    visibilityState: "visible",
    addEventListener() {},
    removeEventListener() {},
  }
  const win = {
    location: {
      href: url.href,
      origin: url.origin,
      protocol: url.protocol,
    },
    addEventListener() {},
    removeEventListener() {},
  }
  const prevWin = globalThis.window
  const prevDoc = globalThis.document
  const prevLoc = globalThis.location
  globalThis.window = win
  globalThis.document = doc
  globalThis.location = win.location
  return {
    jar,
    restore() {
      if (prevWin === undefined) delete globalThis.window
      else globalThis.window = prevWin
      if (prevDoc === undefined) delete globalThis.document
      else globalThis.document = prevDoc
      if (prevLoc === undefined) delete globalThis.location
      else globalThis.location = prevLoc
    },
  }
}

test("sessionHintCookie helpers parse, match origin, and clear both variants", () => {
  assert.equal(isSameOriginUrl("/auth/v1", { href: "https://app.example/x", origin: "https://app.example" }), true)
  assert.equal(isSameOriginUrl("https://app.example/auth/v1", { href: "https://app.example/x", origin: "https://app.example" }), true)
  assert.equal(isSameOriginUrl("https://auth.other/auth/v1", { href: "https://app.example/x", origin: "https://app.example" }), false)
  assert.equal(isSameOriginUrl("/auth/v1", null), false)

  assert.equal(hasSessionHintCookie(""), false)
  assert.equal(hasSessionHintCookie("theme=dark; other=1"), false)
  assert.equal(hasSessionHintCookie("theme=dark; authkit_session=1"), true)
  assert.equal(hasSessionHintCookie("__Host-authkit_session=1"), true)
  assert.equal(hasSessionHintCookie("authkit_session="), false)

  const writes = []
  clearSessionHintCookie(
    {
      set cookie(v) {
        writes.push(v)
      },
      get cookie() {
        return ""
      },
    },
    true
  )
  assert.equal(writes.length, 2)
  assert.ok(writes[0].startsWith("authkit_session=; Path=/; Max-Age=0;"))
  assert.ok(writes[1].startsWith("__Host-authkit_session=; Path=/; Max-Age=0; Secure;"))
})

test("anonymous same-origin boot with no hint cookie fires 0 fetch calls", async () => {
  const env = createBrowserEnv("https://app.example/home")
  try {
    let calls = 0
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async () => {
        calls++
        throw new Error("should not fetch /token on anonymous cold boot")
      },
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls, 0)
      assert.deepEqual(client.getSnapshot(), {
        status: "anonymous",
        reason: "initial",
        continuation: null,
      })
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

test("same-origin boot with authkit_session cookie calls /token and restores session on 200", async () => {
  const env = createBrowserEnv("http://localhost:3000/home", {
    authkit_session: "1",
  })
  try {
    const calls = []
    const accessToken = makeJwt({ sub: "user-123", iat: 1000, exp: 1900 })
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async (input, init) => {
        calls.push({ url: String(input), method: init?.method })
        return new Response(
          JSON.stringify({
            status: "complete",
            token_set: { access_token: accessToken, expires_in: 900 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      },
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls.length, 1)
      assert.equal(calls[0].url, "/auth/v1/token")
      assert.equal(calls[0].method, "POST")
      const snap = client.getSnapshot()
      assert.equal(snap.status, "authenticated")
      assert.equal(snap.userId, "user-123")
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

test("same-origin boot with __Host-authkit_session cookie calls /token and clears stale cookie on 401", async () => {
  const env = createBrowserEnv("https://app.example/home", {
    "__Host-authkit_session": "1",
  })
  try {
    let calls = 0
    const fakeFetch = async () => {
      calls++
      return new Response(
        JSON.stringify({ error: { code: "no_session", message: "No session" } }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      )
    }
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: fakeFetch,
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls, 1)
      assert.equal(client.getSnapshot().status, "anonymous")
      assert.equal(env.jar.has("__Host-authkit_session"), false)
    } finally {
      stop()
    }

    // Subsequent boot after stale cookie was cleared fires 0 fetch calls.
    const nextClient = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: fakeFetch,
    })
    const stopNext = nextClient.start()
    try {
      await nextClient.ready()
      assert.equal(calls, 1)
      assert.equal(nextClient.getSnapshot().status, "anonymous")
    } finally {
      stopNext()
    }
  } finally {
    env.restore()
  }
})

test("same-origin boot clears stale authkit_session cookie on 401 session_revoked", async () => {
  const env = createBrowserEnv("http://localhost:3000/home", {
    authkit_session: "1",
  })
  try {
    let calls = 0
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async () => {
        calls++
        return new Response(
          JSON.stringify({
            error: { code: "session_revoked", message: "Session revoked" },
          }),
          { status: 401, headers: { "Content-Type": "application/json" } }
        )
      },
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls, 1)
      assert.equal(client.getSnapshot().status, "anonymous")
      assert.equal(env.jar.has("authkit_session"), false)
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

test("non-browser environment without window/document still calls /token", async () => {
  let calls = 0
  const client = createAuthClient({
    baseUrl: "https://auth.example/auth/v1",
    dpop: false,
    sessionHint: false,
    fetch: async () => {
      calls++
      return new Response(
        JSON.stringify({ error: { code: "no_session", message: "No session" } }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      )
    },
  })
  const stop = client.start()
  try {
    await client.ready()
    assert.equal(calls, 1)
    assert.equal(client.getSnapshot().status, "anonymous")
  } finally {
    stop()
  }
})

test("same-origin boot keeps hint cookie when /token returns transient 500", async () => {
  const env = createBrowserEnv("https://app.example/home", {
    "__Host-authkit_session": "1",
  })
  try {
    let calls = 0
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async () => {
        calls++
        return new Response(
          JSON.stringify({ error: { code: "internal_error", message: "boom" } }),
          { status: 500, headers: { "Content-Type": "application/json" } }
        )
      },
    })
    const stop = client.start()
    try {
      // Wait for the initial refresh promise to settle.
      await new Promise((r) => setTimeout(r, 20))
      assert.equal(calls, 1)
      assert.equal(client.getSnapshot().status, "loading")
      assert.equal(env.jar.get("__Host-authkit_session"), "1")
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

test("cross-origin baseUrl still calls /token when document.cookie is empty", async () => {
  const env = createBrowserEnv("https://app.example/home")
  try {
    let calls = 0
    const client = createAuthClient({
      baseUrl: "https://auth.other.example/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async () => {
        calls++
        return new Response(
          JSON.stringify({ error: { code: "no_session", message: "No session" } }),
          { status: 401, headers: { "Content-Type": "application/json" } }
        )
      },
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls, 1)
      assert.equal(client.getSnapshot().status, "anonymous")
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

test("explicit refresh() still calls /token even after anonymous cold boot", async () => {
  const env = createBrowserEnv("https://app.example/home")
  try {
    let calls = 0
    const accessToken = makeJwt({ sub: "user-456", iat: 1000, exp: 1900 })
    const client = createAuthClient({
      baseUrl: "/auth/v1",
      dpop: false,
      sessionHint: false,
      fetch: async () => {
        calls++
        return new Response(
          JSON.stringify({
            status: "complete",
            token_set: { access_token: accessToken, expires_in: 900 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      },
    })
    const stop = client.start()
    try {
      await client.ready()
      assert.equal(calls, 0)
      assert.equal(await client.refresh(), true)
      assert.equal(calls, 1)
      assert.equal(client.getSnapshot().status, "authenticated")
    } finally {
      stop()
    }
  } finally {
    env.restore()
  }
})

// A browser holding a remembered session, against a /token that refuses the
// first `refusals` proofs.
async function bootRefused(refusals) {
  const env = createBrowserEnv("https://app.example/home", {
    "__Host-authkit_session": "1",
  })
  const data = new Map([
    ["hint", JSON.stringify({ userId: "user-1", expiresAt: Date.now() + 60_000 })],
  ])
  const proofs = []
  const client = createAuthClient({
    baseUrl: "https://app.example/auth/v1",
    sessionHint: {
      key: "hint",
      storage: {
        getItem: (k) => data.get(k) ?? null,
        setItem: (k, v) => data.set(k, v),
        removeItem: (k) => data.delete(k),
      },
    },
    fetch: async (_input, init) => {
      proofs.push(new Headers(init.headers).get("DPoP"))
      const refused = proofs.length <= refusals
      return new Response(
        JSON.stringify(
          refused
            ? { error: { code: "sender_proof_required", message: "refused" } }
            : {
                status: "complete",
                token_set: {
                  access_token: makeJwt({ sub: "user-1", iat: 1000, exp: 1900 }),
                  expires_in: 900,
                },
              }
        ),
        { status: refused ? 401 : 200, headers: { "Content-Type": "application/json" } }
      )
    },
  })
  const stop = client.start()
  try {
    await client.ready(AbortSignal.timeout(2_000))
    return { snapshot: client.getSnapshot(), proofs, hint: data.get("hint"), jar: env.jar }
  } finally {
    stop()
    env.restore()
  }
}

test("a session refused with a fresh proof too settles signed out and forgets its hints", async () => {
  const { snapshot, proofs, hint, jar } = await bootRefused(Infinity)
  assert.equal(snapshot.status, "anonymous")
  assert.equal(proofs.length, 2)
  assert.ok(proofs[0] && proofs[1] && proofs[0] !== proofs[1])
  assert.equal(hint, undefined)
  assert.equal(jar.has("__Host-authkit_session"), false)
})

test("one refused proof is retried and keeps the session", async () => {
  const { snapshot, proofs } = await bootRefused(1)
  assert.equal(snapshot.status, "authenticated")
  assert.equal(proofs.length, 2)
})

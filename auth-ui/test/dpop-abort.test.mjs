import assert from "node:assert/strict"
import test from "node:test"
import { dpopFetch, loadDPoPKey } from "../src/client/dpop.ts"
import { createResourceTokens } from "../src/client/resource.ts"

const decodeProofClaims = (proof) =>
  JSON.parse(Buffer.from(proof.split(".")[1], "base64url").toString("utf8"))

test("dpopFetch retries a safe GET once with a fresh jti on 401 invalid_dpop_proof", async () => {
  const key = await loadDPoPKey("test-dpop-safe-retry")
  const nonces = new Map([["https://api.example", "nonce-1"]])
  const seen = []

  const fakeFetch = async (_input, init) => {
    const proof = new Headers(init?.headers).get("DPoP")
    assert.ok(proof, "expected DPoP header")
    seen.push(decodeProofClaims(proof))
    if (seen.length === 1) {
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": `DPoP error="invalid_dpop_proof", algs="ES256"`,
          "DPoP-Nonce": "nonce-2",
        },
      })
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 })
  }

  const res = await dpopFetch(
    fakeFetch,
    key,
    nonces,
    "https://api.example/v1/merchant/psps",
    { method: "GET" },
    "access-token-1"
  )

  assert.equal(res.status, 200)
  assert.equal(seen.length, 2)
  assert.notEqual(seen[0].jti, seen[1].jti, "retry must sign a fresh jti")
  assert.equal(seen[0].nonce, "nonce-1")
  assert.equal(seen[1].nonce, "nonce-2", "retry must adopt returned DPoP-Nonce")
})

test("dpopFetch retries a safe GET at most once on persistent 401 invalid_dpop_proof", async () => {
  const key = await loadDPoPKey("test-dpop-safe-cap")
  const nonces = new Map()
  let calls = 0

  const fakeFetch = async () => {
    calls++
    return new Response(null, {
      status: 401,
      headers: {
        "WWW-Authenticate": `DPoP error="invalid_dpop_proof", algs="ES256"`,
      },
    })
  }

  const res = await dpopFetch(
    fakeFetch,
    key,
    nonces,
    "https://api.example/v1/merchant/psps",
    { method: "GET" },
    "access-token-1"
  )

  assert.equal(res.status, 401)
  assert.equal(calls, 2)
})

test("dpopFetch does NOT retry a POST on 401 invalid_dpop_proof", async () => {
  const key = await loadDPoPKey("test-dpop-post-no-retry")
  const nonces = new Map()
  let calls = 0

  const fakeFetch = async () => {
    calls++
    return new Response(null, {
      status: 401,
      headers: {
        "WWW-Authenticate": `DPoP error="invalid_dpop_proof", algs="ES256"`,
      },
    })
  }

  const res = await dpopFetch(
    fakeFetch,
    key,
    nonces,
    "https://api.example/v1/merchant/psps",
    { method: "POST", body: "{}" },
    "access-token-1"
  )

  assert.equal(res.status, 401)
  assert.equal(calls, 1)
})

test("resourceFetch recovers from an aborted GET followed by a 401 invalid_dpop_proof refetch", async () => {
  const key = await loadDPoPKey("test-resource-abort-retry")
  const nonces = new Map([["https://api.example", "nonce-current"]])
  let apiCalls = 0
  const jtis = []

  const fakeFetch = async (input, init) => {
    const url = String(input)
    if (url.endsWith("/oauth2/token")) {
      return new Response(
        JSON.stringify({
          access_token: "res-tok-1",
          token_type: "DPoP",
          expires_in: 300,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    apiCalls++
    const proof = new Headers(init?.headers).get("DPoP")
    assert.ok(proof)
    jtis.push(decodeProofClaims(proof).jti)
    if (apiCalls === 1) {
      const err = new Error("The operation was aborted.")
      err.name = "AbortError"
      throw err
    }
    if (apiCalls === 2) {
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": `DPoP error="invalid_dpop_proof", algs="ES256"`,
        },
      })
    }
    return new Response(JSON.stringify({ items: [] }), { status: 200 })
  }

  const resources = createResourceTokens(
    {
      clientId: "console",
      tokenEndpoint: "https://auth.example/oauth2/token",
      dpop: true,
    },
    {
      fetch: fakeFetch,
      nonces,
      session: async () => ({
        token: "session-tok-1",
        userId: "u-1",
        key: async () => key,
      }),
    }
  )

  // First GET aborts (net::ERR_ABORTED).
  await assert.rejects(
    () =>
      resources.resourceFetch("https://api.example/v1/merchant/psps", {
        resource: "https://api.example",
      }),
    { name: "AbortError" }
  )

  // Immediate refetch receives transient 401 invalid_dpop_proof once, retries with a fresh proof, and succeeds.
  const res = await resources.resourceFetch(
    "https://api.example/v1/merchant/psps",
    { resource: "https://api.example" }
  )
  assert.equal(res.status, 200)
  assert.equal(apiCalls, 3)
  assert.equal(new Set(jtis).size, 3, "each attempt must carry a unique jti")
})

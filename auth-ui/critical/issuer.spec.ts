import { test, open, seed, login } from "./browser"
import { expect } from "@playwright/test"

// This is the real authorization server. The only interception below changes
// the authorization request nonce to prove a genuine signed mismatch is refused,
// and holds one token exchange.
test("AK-UI-16: AK-J29-C07: issuer proof binds a server nonce and retains only the current ID token", async ({
  page,
  request,
  context,
}) => {
  const alice = await seed(request)
  const bob = await seed(request)
  // Both routes stay for the whole test and act only when armed. Removing the
  // last route (a `times: 1` route expiring) turns interception off, and doing
  // that while the popup's authorization redirect was paused stranded its
  // navigation until the test timed out.
  let issuedNonce: string | undefined
  await context.route("**/oauth2/authorize?**", (route) => {
    const nonce = issuedNonce
    issuedNonce = undefined
    if (nonce === undefined) return route.continue()
    const url = new URL(route.request().url())
    url.searchParams.set("nonce", nonce)
    return route.continue({ url: url.toString() })
  })
  let hold: { arrived: () => void; released: Promise<void> } | undefined
  await page.route("**/oauth2/token", async (route) => {
    const held = hold
    hold = undefined
    if (held) {
      held.arrived()
      await held.released
    }
    await route.continue()
  })
  await open(page)
  expect(
    await page.evaluate(
      () =>
        typeof (window.ak.issuer as unknown as { getIDToken?: unknown })
          .getIDToken
    )
  ).toBe("function")
  const idToken = () =>
    page.evaluate(() =>
      (
        window.ak.issuer as unknown as { getIDToken(): string | null }
      ).getIDToken()
    )
  expect(await idToken()).toBeNull()
  for (const nonce of ["", " ", "\u0000"]) {
    const error = await page.evaluate(async (nonce) => {
      try {
        await window.ak.issuer.signIn({ nonce })
        return null
      } catch (error) {
        return (error as { error?: string }).error
      }
    }, nonce)
    expect(error).toBe("invalid_request")
  }
  async function signIn(
    who: typeof alice,
    nonce?: string,
    waitForExchange = false,
    observedNonce = nonce
  ) {
    const authorization = context.waitForEvent(
      "request",
      (r) => new URL(r.url()).pathname === "/oauth2/authorize"
    )
    const popupReady = page.waitForEvent("popup")
    await page.evaluate((nonce) => {
      window.ak.issuerResult = undefined
      const options = {
        popup: true,
        prompt: "login" as const,
        maxAge: 0,
        ...(nonce === undefined ? {} : { nonce }),
      }
      void window.ak.issuer.signIn(options).then(
        () => {
          window.ak.issuerResult = { ok: true }
        },
        (error) => {
          window.ak.issuerResult = {
            ok: false,
            error: (error as { error?: string }).error,
          }
        }
      )
    }, nonce)
    const popup = await popupReady
    const requested = new URL((await authorization).url())
    expect(requested.searchParams.get("code_challenge_method")).toBe("S256")
    expect(requested.searchParams.get("code_challenge")).toBeTruthy()
    expect(requested.searchParams.get("state")).toBeTruthy()
    expect(requested.searchParams.get("nonce")).toBeTruthy()
    expect(requested.searchParams.get("state")).not.toBe(
      requested.searchParams.get("nonce")
    )
    if (nonce !== undefined)
      expect(requested.searchParams.get("nonce")).toBe(observedNonce)
    await popup.waitForURL(
      (url) =>
        url.pathname === "/authorize" && url.searchParams.has("authorization")
    )
    await expect(popup.getByTestId("session-status")).not.toHaveText("loading")
    expect((await login(popup, who)).status).toBe("complete")
    let release = () => {}
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    const arrived = new Promise<void>((resolve) => {
      if (waitForExchange) hold = { arrived: resolve, released }
    })
    await popup.evaluate(async () => {
      const id = new URLSearchParams(location.search).get("authorization")!
      await window.ak.client.getOAuthAuthorization(id)
      const answer = await window.ak.client.approveOAuthAuthorization(id, {
        consent: true,
      })
      location.assign(answer.redirect_to)
    })
    if (waitForExchange) {
      await arrived
      expect(await idToken()).toBeNull()
      release()
    }
    await expect
      .poll(() => page.evaluate(() => window.ak.issuerResult))
      .toBeTruthy()
    return page.evaluate(() => window.ak.issuerResult!)
  }
  expect(await signIn(alice, "server-issued-proof-nonce")).toEqual({ ok: true })
  const decode = (raw: string) =>
    JSON.parse(Buffer.from(raw.split(".")[1], "base64url").toString()) as {
      sub: string
      nonce: string
    }
  expect(decode((await idToken())!)).toMatchObject({
    sub: alice.id,
    nonce: "server-issued-proof-nonce",
  })
  expect(await signIn(bob, undefined, true)).toEqual({ ok: true })
  expect(decode((await idToken())!).sub).toBe(bob.id)
  await page.evaluate(() => window.ak.issuer.signOut({ redirect: false }))
  expect(await idToken()).toBeNull()
  expect(await signIn(alice, "current-proof-before-refusal")).toEqual({
    ok: true,
  })
  issuedNonce = "different-real-issued-nonce"
  expect(
    await signIn(
      bob,
      "expected-proof-nonce",
      false,
      "different-real-issued-nonce"
    )
  ).toEqual({
    ok: false,
    error: "invalid_grant",
  })
  expect(await idToken()).toBeNull()

  // A popup the user really closes still settles as closed once the grace
  // for an already-posted answer has passed.
  const closing = page.waitForEvent("popup")
  await page.evaluate(() => {
    window.ak.issuerResult = undefined
    void window.ak.issuer.signIn({ popup: true }).then(
      () => {
        window.ak.issuerResult = { ok: true }
      },
      (error) => {
        window.ak.issuerResult = {
          ok: false,
          error: (error as { error?: string }).error,
        }
      }
    )
  })
  const abandoned = await closing
  await abandoned.waitForURL((url) => url.pathname === "/authorize")
  await abandoned.close()
  await expect
    .poll(() => page.evaluate(() => window.ak.issuerResult))
    .toEqual({ ok: false, error: "popup_closed" })
  expect(await idToken()).toBeNull()
})

test("AK-UI-30: a failed issuer refresh retries only from a started client, never on its own", async ({
  page,
  request,
}) => {
  await page.clock.install()
  const alice = await seed(request)
  let failing = false
  let exchanges = 0
  await page.route("**/oauth2/token", (route) => {
    exchanges++
    if (!failing) return route.continue()
    return route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ error: "temporarily_unavailable" }),
    })
  })
  await open(page)
  const popupReady = page.waitForEvent("popup")
  await page.evaluate(() => {
    window.ak.issuerResult = undefined
    void window.ak.issuer.signIn({ popup: true }).then(
      () => (window.ak.issuerResult = { ok: true }),
      (error) =>
        (window.ak.issuerResult = {
          ok: false,
          error: (error as { error?: string }).error,
        })
    )
  })
  const popup = await popupReady
  await popup.waitForURL(
    (url) =>
      url.pathname === "/authorize" && url.searchParams.has("authorization")
  )
  await expect(popup.getByTestId("session-status")).not.toHaveText("loading")
  expect((await login(popup, alice)).status).toBe("complete")
  await popup.evaluate(async () => {
    const id = new URLSearchParams(location.search).get("authorization")!
    await window.ak.client.getOAuthAuthorization(id)
    const answer = await window.ak.client.approveOAuthAuthorization(id, {
      consent: true,
    })
    location.assign(answer.redirect_to)
  })
  await expect
    .poll(() => page.evaluate(() => window.ak.issuerResult))
    .toEqual({ ok: true })
  // The issuer is not started here: two failed refreshes are two requests,
  // and nothing retries them.
  failing = true
  exchanges = 0
  for (let i = 0; i < 2; i++)
    expect(await page.evaluate(() => window.ak.issuer.refresh())).toBe(false)
  expect(exchanges).toBe(2)
  await page.clock.fastForward(12_000)
  await page.waitForTimeout(500)
  expect(exchanges).toBe(2)
  const expiry = () =>
    page.evaluate(() => {
      const session = window.ak.issuer.getSnapshot()
      return session.status === "authenticated" ? session.expiresAt : null
    })
  const expiresAt = (await expiry())!
  expect(expiresAt).toBeGreaterThan(0)

  // Started, it refreshes a minute before the 15-minute token ends, and
  // retries a failure until one succeeds.
  exchanges = 0
  await page.evaluate(() => {
    window.ak.issuer.start()
  })
  await page.clock.fastForward("14:05")
  await expect.poll(() => exchanges).toBe(1)
  failing = false
  await expect
    .poll(async () => {
      await page.clock.fastForward(5_000)
      return expiry()
    })
    .toBeGreaterThan(expiresAt)
})

import { expect, type BrowserContext } from "@playwright/test"
import { login, open, seed, settle, test } from "./browser"

// A browser whose clock is wrong signs every DPoP proof with that clock's
// iat. AuthKit answers use_dpop_nonce with a server nonce, and judges a
// proof carrying it by its own clock (RFC 9449 §8, §9, §11.1).
const skews = [
  { native: "AK-UI-32", issuer: "AK-UI-34", label: "fast", ms: 600_000 },
  { native: "AK-UI-33", issuer: "AK-UI-35", label: "slow", ms: -600_000 },
]

type Proven = {
  path: string
  status: number
  iat: number
  nonce?: string
  // The answer's DPoP-Nonce and whether it refused for want of one.
  issued?: string
  challenge: boolean
  sentAt: number
}

// Every request the context sends with a DPoP proof, and its answer.
function proofs(context: BrowserContext) {
  const seen: Proven[] = []
  context.on("requestfinished", async (request) => {
    const proof = await request.headerValue("dpop")
    const response = await request.response()
    if (!proof || !response) return
    const claims = JSON.parse(
      Buffer.from(proof.split(".")[1], "base64url").toString()
    ) as { iat: number; nonce?: string }
    const issued = (await response.headerValue("dpop-nonce")) ?? undefined
    const challenge =
      /error="use_dpop_nonce"/.test(
        (await response.headerValue("www-authenticate")) ?? ""
      ) ||
      (response.status() === 400 &&
        (await response.text().catch(() => "")).includes('"use_dpop_nonce"'))
    seen.push({
      path: new URL(request.url()).pathname,
      status: response.status(),
      iat: claims.iat,
      nonce: claims.nonce,
      issued,
      challenge,
      sentAt: request.timing().startTime,
    })
  })
  return seen
}

// Each proof was signed by the wrong clock; the first is refused for want
// of a nonce, and the rest carry the one it gave.
function signedByWrongClock(seen: Proven[], skewMs: number) {
  for (const p of seen)
    expect(Math.abs(p.iat * 1000 - (p.sentAt + skewMs))).toBeLessThan(60_000)
  const first = seen.findIndex((p) => p.challenge)
  expect(first).toBeGreaterThanOrEqual(0)
  expect(seen[first].issued).toBeTruthy()
  expect(seen.slice(first + 1).every((p) => !!p.nonce)).toBe(true)
}

for (const skew of skews) {
  test(`${skew.native}: a browser clock ten minutes ${skew.label} signs in, refreshes and calls AuthKit and a host API with one server nonce`, async ({
    page,
    context,
    request,
  }) => {
    await page.clock.install({ time: Date.now() + skew.ms })
    const seen = proofs(context)
    await open(page)
    // The page's restore is refused for want of a nonce and sent again with
    // it; a sign-in sent before that answer would carry none.
    await expect
      .poll(() => seen.some((p) => p.path === "/auth/v1/token" && !!p.nonce))
      .toBe(true)
    const who = await seed(request)
    expect((await login(page, who)).status).toBe("complete")
    await expect(page.getByTestId("session-status")).toHaveText("authenticated")
    expect(await settle(page, () => window.ak.client.refresh())).toBe(true)
    expect(
      await settle(page, async () => (await window.ak.client.getMe())?.id)
    ).toBe(who.id)
    expect(
      await settle(page, async () => {
        const res = await window.ak.client.authFetch("/api/whoami")
        return { status: res.status, body: (await res.json()) as unknown }
      })
    ).toEqual({ status: 200, body: { user_id: who.id } })
    await expect
      .poll(() => seen.some((p) => p.path === "/api/whoami"))
      .toBe(true)
    signedByWrongClock(seen, skew.ms)
    // The client keeps the nonce: one refusal in all.
    expect(seen.filter((p) => p.challenge)).toHaveLength(1)
    for (const path of ["/auth/v1/password/login", "/auth/v1/token"])
      expect(seen.some((p) => p.path === path && p.status === 200)).toBe(true)
  })

  test(`${skew.issuer}: the issuer client with a clock ten minutes ${skew.label} signs in, refreshes and reads userinfo with server nonces`, async ({
    page,
    context,
    request,
  }) => {
    await page.clock.install({ time: Date.now() + skew.ms })
    const alice = await seed(request)
    const seen = proofs(context)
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
    expect(
      await page.evaluate(() =>
        (
          window.ak.issuer as unknown as { getIDToken(): string | null }
        ).getIDToken()
      )
    ).toBeTruthy()
    expect(await page.evaluate(() => window.ak.issuer.refresh())).toBe(true)
    expect(
      await settle(page, async () => {
        const res = await window.ak.issuer.authFetch("/oauth2/userinfo")
        return {
          status: res.status,
          sub: ((await res.json()) as { sub?: string }).sub,
        }
      })
    ).toEqual({ status: 200, sub: alice.id })
    await expect
      .poll(() => seen.some((p) => p.path === "/oauth2/userinfo"))
      .toBe(true)
    // RFC 9449 §8: the token endpoint refuses the issuer client's first
    // proof 400 use_dpop_nonce; the code exchange and the refresh then go
    // through with its nonce, and userinfo takes it too.
    const issuer = seen.filter((p) => p.path.startsWith("/oauth2/"))
    signedByWrongClock(issuer, skew.ms)
    expect(issuer.filter((p) => p.challenge)).toEqual([
      expect.objectContaining({ path: "/oauth2/token", status: 400 }),
    ])
    expect(
      issuer.filter((p) => p.path === "/oauth2/token" && p.status === 200)
    ).toHaveLength(2)
  })
}

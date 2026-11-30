import { expect, type Page } from "@playwright/test"
import { login, open, seed, settle, test } from "./browser"

declare global {
  interface Window {
    probe: {
      client: import("@openrails/auth-ui/client").AuthClient
      stops: (() => void)[]
      seen: string[]
    }
  }
}

// Every POST /token the page sends: restores and refreshes.
function tokenPosts(page: Page) {
  const posts: number[] = []
  page.on("request", (request) => {
    if (
      request.method() === "POST" &&
      new URL(request.url()).pathname === "/auth/v1/token"
    )
      posts.push(Date.now())
  })
  return posts
}

// A second client with its own key and hint, signed in and then started once
// (started first, it would send a restore of its own).
async function probeClient(
  page: Page,
  who: { email: string; password: string },
  refreshLeadSeconds: number
) {
  return settle(
    page,
    async ({ who, refreshLeadSeconds }) => {
      const client = window.ak.createAuthClient({
        baseUrl: "/auth/v1",
        refreshLeadSeconds,
        sessionKeyName: "critical:probe-key",
        sessionHint: { key: "critical:probe-hint" },
      })
      const result = await client.signInWithPassword({
        identifier: who.email,
        password: who.password,
      })
      window.probe = { client, stops: [client.start()], seen: [] }
      client.subscribe(() =>
        window.probe.seen.push(client.getSnapshot().status)
      )
      const session = client.getSnapshot()
      return {
        status: result.status,
        expiresIn:
          session.status === "authenticated" && session.expiresAt !== null
            ? session.expiresAt - Date.now()
            : null,
      }
    },
    { who, refreshLeadSeconds }
  )
}

// Opens the page and waits out its own restore, which goes out unawaited.
async function openRestored(page: Page) {
  const restored = page.waitForResponse(
    (response) => new URL(response.url()).pathname === "/auth/v1/token"
  )
  await open(page)
  await restored
}

async function setVisibility(page: Page, state: "hidden" | "visible") {
  await page.evaluate((state) => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => state,
    })
    document.dispatchEvent(new Event("visibilitychange"))
  }, state)
}

test("AK-UI-25: a browser with nothing to restore is signed out at once while its restore is still out", async ({
  page,
  request,
}) => {
  let release = () => {}
  let held: Promise<void> | null = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(
    (url) => url.pathname === "/auth/v1/token",
    async (route) => {
      if (held) await held
      await route.continue()
    }
  )
  const posts = tokenPosts(page)
  // No session key and no hint: nothing waits for the held restore.
  await open(page)
  await expect.poll(() => posts.length).toBe(1)
  expect(
    await settle(page, async () => {
      await window.ak.client.ready()
      return window.ak.client.getSnapshot().status
    })
  ).toBe("anonymous")
  held = null
  release()
  // A hint (and the key) means a session may come back: that restore is
  // awaited.
  const who = await seed(request)
  expect((await login(page, who)).status).toBe("complete")
  await page.reload()
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")
  expect(posts).toHaveLength(2)
})

test("AK-UI-26: a fast local clock moves no refresh, and a client runs until its last start stops", async ({
  page,
  request,
}) => {
  // 45 s fast: inside AuthKit's DPoP proof window, past a refresh planned
  // from the token's exp.
  await page.clock.install({ time: Date.now() + 45_000 })
  await openRestored(page)
  const who = await seed(request)
  const posts = tokenPosts(page)
  const signedIn = await probeClient(page, who, 860)
  expect(signedIn.status).toBe("complete")
  // The token's lifetime counts from its receipt here, not the clock's exp.
  expect(signedIn.expiresIn).toBeGreaterThan(880_000)
  expect(signedIn.expiresIn).toBeLessThanOrEqual(900_000)
  await page.waitForTimeout(3_000)
  expect(posts).toEqual([])
  // A second start's stop leaves the first running: it still follows
  // another tab's sign-out.
  await page.evaluate(() => {
    const stop = window.probe.client.start()
    stop()
    window.probe.seen.length = 0
    localStorage.removeItem("critical:probe-hint")
    window.dispatchEvent(
      new StorageEvent("storage", { key: "critical:probe-hint" })
    )
  })
  await expect
    .poll(() => page.evaluate(() => window.probe.seen))
    .toContain("anonymous")
  expect(
    await page.evaluate(() => window.probe.client.getSnapshot().status)
  ).toBe("anonymous")
  await page.evaluate(() => window.probe.stops.splice(0).forEach((s) => s()))
})

test("AK-UI-27: a refresh that falls due while the page is hidden waits until it is shown", async ({
  page,
  request,
}) => {
  await page.clock.install()
  await openRestored(page)
  const who = await seed(request)
  const posts = tokenPosts(page)
  expect((await probeClient(page, who, 300)).status).toBe("complete")
  await setVisibility(page, "hidden")
  // Past the refresh due 600 s after receipt.
  await page.clock.fastForward("10:05")
  await page.waitForTimeout(1_500)
  expect(posts).toEqual([])
  await setVisibility(page, "visible")
  await expect.poll(() => posts.length).toBeGreaterThan(0)
  await page.evaluate(() => window.probe.stops.splice(0).forEach((s) => s()))
})

test("AK-UI-31: the stylesheet installs when the first surface shows, not on import", async ({
  page,
}) => {
  const installed = () =>
    page.evaluate(() => !!document.getElementById("openrails-auth-ui-styles"))
  // The page imports every styled entry and holds a closed sign-in dialog.
  await openRestored(page)
  expect(await installed()).toBe(false)
  await page.getByRole("button", { name: "Open sign in", exact: true }).click()
  const dialog = page.getByRole("dialog")
  await expect(dialog).toBeVisible()
  expect(await installed()).toBe(true)
  // Styled as before: the popup is a fixed, rounded card above its backdrop.
  expect(
    await dialog.evaluate((el) => {
      const style = getComputedStyle(el)
      return {
        position: style.position,
        radius: style.borderTopLeftRadius !== "0px",
        zIndex: style.zIndex,
      }
    })
  ).toEqual({ position: "fixed", radius: true, zIndex: "50" })
})

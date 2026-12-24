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

async function setVisibility(page: Page, state: "hidden" | "visible") {
  await page.evaluate((state) => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => state,
    })
    document.dispatchEvent(new Event("visibilitychange"))
  }, state)
}

test("AK-UI-25: an anonymous browser skips POST /token on cold boot, while a signed-in browser restores from its session hint cookie", async ({
  page,
  request,
}) => {
  let release = () => {}
  let held: Promise<void> | null = null
  await page.route(
    (url) => url.pathname === "/auth/v1/token",
    async (route) => {
      if (held) await held
      await route.continue()
    }
  )
  const posts = tokenPosts(page)
  // Cold anonymous visit: no session hint cookie, 0 POST /token requests.
  await open(page)
  expect(
    await settle(page, async () => {
      await window.ak.client.ready()
      return window.ak.client.getSnapshot().status
    })
  ).toBe("anonymous")
  expect(posts).toHaveLength(0)

  // Signing in sets the non-HttpOnly session hint cookie alongside the HttpOnly refresh cookie.
  const who = await seed(request)
  expect((await login(page, who)).status).toBe("complete")
  expect(await page.evaluate(() => document.cookie)).toContain(
    "authkit_session=1"
  )

  // Reloading with the hint cookie fires POST /token and awaits restore.
  held = new Promise<void>((resolve) => {
    release = resolve
  })
  const reloaded = page.reload()
  await expect.poll(() => posts.length).toBe(1)
  held = null
  release()
  await reloaded
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")

  // Clearing localStorage still restores because the server session hint cookie remains.
  await page.evaluate(() => localStorage.clear())
  await page.reload()
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")
  expect(posts).toHaveLength(2)

  // Signing out clears the hint cookie, so reloading fires 0 new POST /token requests.
  await page.evaluate(() => window.ak.client.signOut())
  await expect(page.getByTestId("session-status")).toHaveText("anonymous")
  expect(await page.evaluate(() => document.cookie)).not.toContain(
    "authkit_session="
  )
  await page.reload()
  await expect(page.getByTestId("session-status")).toHaveText("anonymous")
  expect(posts).toHaveLength(2)
})

test("AK-UI-26: a fast local clock moves no refresh, and a client runs until its last start stops", async ({
  page,
  request,
}) => {
  // 45 s fast: inside AuthKit's DPoP proof window, past a refresh planned
  // from the token's exp.
  await page.clock.install({ time: Date.now() + 45_000 })
  await open(page)
  const who = await seed(request)
  const signedIn = await probeClient(page, who, 860)
  expect(signedIn.status).toBe("complete")
  // The token's lifetime counts from its receipt here, not the clock's exp.
  expect(signedIn.expiresIn).toBeGreaterThan(880_000)
  expect(signedIn.expiresIn).toBeLessThanOrEqual(900_000)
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
  // Once the last start stops, it no longer follows another tab's sign-in.
  expect(
    await page.evaluate(() => {
      const { stops, seen } = window.probe
      stops.splice(0).forEach((stop) => stop())
      seen.length = 0
      localStorage.setItem(
        "critical:probe-hint",
        JSON.stringify({
          userId: "00000000-0000-4000-8000-000000000099",
          expiresAt: Date.now() + 60_000,
        })
      )
      window.dispatchEvent(
        new StorageEvent("storage", { key: "critical:probe-hint" })
      )
      return seen
    })
  ).toEqual([])
})

test("AK-UI-27: a refresh that falls due while the page is hidden waits until it is shown", async ({
  page,
  request,
}) => {
  await page.clock.install()
  await open(page)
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

test("AK-UI-39: a browser that lost its session key settles signed out and signs in again", async ({
  page,
  request,
}) => {
  await open(page)
  const who = await seed(request)
  expect((await login(page, who)).status).toBe("complete")
  // The refresh cookie and the hint outlive the key the session is bound to.
  await page.evaluate(
    () =>
      new Promise<void>((resolve, reject) => {
        const gone = indexedDB.deleteDatabase("authkit")
        gone.onsuccess = () => resolve()
        gone.onerror = () => reject(gone.error)
      })
  )
  await page.reload()
  await expect(page.getByTestId("session-status")).toHaveText("anonymous")
  expect(
    await page.evaluate(() => localStorage.getItem("authkit:session:/auth/v1"))
  ).toBeNull()
  expect((await login(page, who)).status).toBe("complete")
  await page.reload()
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")
})

test("AK-UI-40: a tab open since before the site's data was cleared follows another tab's new sign-in", async ({
  page,
  request,
}) => {
  await open(page)
  const who = await seed(request)
  expect((await login(page, who)).status).toBe("complete")
  await page.context().clearCookies()
  await page.evaluate(
    () =>
      new Promise<void>((resolve, reject) => {
        localStorage.clear()
        const gone = indexedDB.deleteDatabase("authkit")
        gone.onsuccess = () => resolve()
        gone.onerror = () => reject(gone.error)
      })
  )
  const other = await page.context().newPage()
  await open(other)
  expect((await login(other, who)).status).toBe("complete")
  // This tab still signs with the key the new sign-in replaced.
  expect(await page.evaluate(() => window.ak.client.refresh())).toBe(true)
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")
  await expect(other.getByTestId("session-status")).toHaveText("authenticated")
  await other.reload()
  await expect(other.getByTestId("session-status")).toHaveText("authenticated")
})

test("AK-UI-31: the stylesheet installs when the first surface shows, not on import", async ({
  page,
}) => {
  const installed = () =>
    page.evaluate(() => !!document.getElementById("openrails-auth-ui-styles"))
  // The page imports every styled entry and holds a closed sign-in dialog.
  await open(page)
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

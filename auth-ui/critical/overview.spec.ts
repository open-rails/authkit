import { expect, type Page } from "@playwright/test"
import { enrollRequired, login, open, seed, test } from "./browser"

const whole = new Intl.NumberFormat("en")
const figure = (page: Page, name: string) =>
  page.locator(`[data-figure="${name}"] [data-figure-value]`)

test("AK-UI-36: the users overview shows AuthKit's registrations and active users, in the console and embedded on a host page", async ({
  page,
  request,
}) => {
  const operator = await seed(request, { rootRole: "operator" })
  // A root operator holds nothing in the tenant, so its persona is hidden.
  await open(page, `?admin-users&tenant=${operator.tenant_id}`)
  const signedIn = await login(page, operator)
  if (signedIn.status !== "enrollment_required")
    throw new Error("operator needs MFA")
  await enrollRequired(page, signedIn.enrollment.token_set)

  // The suite runs one case at a time: nothing else counts while this reads.
  const metrics = await page.evaluate(() => window.ak.admin.userMetrics())
  expect(metrics.days).toHaveLength(30)
  const today = metrics.days[29]
  expect(today.registered).toBeGreaterThanOrEqual(1)
  expect(today.active).toBeGreaterThanOrEqual(1)
  expect(metrics.monthly_active).toBeGreaterThanOrEqual(today.active)

  await page.getByRole("link", { name: "Overview", exact: true }).click()
  await expect(page).toHaveURL(/\/directory\/overview$/)
  await expect(figure(page, "registered")).toHaveText(
    whole.format(today.registered)
  )
  await expect(figure(page, "active")).toHaveText(whole.format(today.active))
  await expect(figure(page, "monthly_active")).toHaveText(
    whole.format(metrics.monthly_active)
  )
  await expect(figure(page, "stickiness")).toHaveText(
    new Intl.NumberFormat("en", {
      style: "percent",
      maximumFractionDigits: 1,
    }).format(metrics.stickiness)
  )

  // Each figure says what it counts.
  await page
    .getByRole("button", { name: "About Active today", exact: true })
    .hover()
  await expect(
    page.getByText(/^Accounts that made a signed-in request/)
  ).toBeVisible()

  // The chart over a week: a column per day, the focused day's figures, the table.
  await page.getByLabel("Range", { exact: true }).selectOption("7")
  const columns = page.locator('[data-authui="users-overview-columns"]')
  await expect(columns.locator("[data-day]")).toHaveCount(7)
  await columns.getByRole("img").focus()
  await page.keyboard.press("End")
  const tooltip = page.locator('[data-authui="users-overview-tooltip"]')
  await expect(tooltip.locator('[data-figure="active"] dd')).toHaveText(
    whole.format(today.active)
  )
  await test.info().attach("console overview", {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  })
  await page.getByRole("button", { name: "Show as table", exact: true }).click()
  const rows = page.locator('[data-authui="users-overview-table"] tbody tr')
  await expect(rows).toHaveCount(7)
  await expect(rows.first()).toHaveAttribute("data-day", today.date)

  // Embedded on a host page, outside the console and its router.
  await page.goto("/?users-overview")
  await expect(page.getByTestId("session-status")).toHaveText("authenticated")
  await expect(figure(page, "active")).toHaveText(whole.format(today.active))
  await expect(
    page.locator('[data-authui="users-overview-columns"] [data-day]')
  ).toHaveCount(7)
  await expect(page.getByRole("link", { name: "Overview" })).toHaveCount(0)
  expect(new URL(page.url()).pathname).toBe("/")
  await test.info().attach("embedded overview", {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  })
})

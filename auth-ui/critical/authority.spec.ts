import { test } from "./browser"
import { expect } from "@playwright/test"
import { enrollRequired, login, open, seed } from "./browser"

test("AK-UI-21: native Users and Members invitations respect the mounted application's feature flag", async ({
  browser,
  request,
}, info) => {
  const methods = new Set<string>()
  for (const enabled of [false, true]) {
    const context = await browser.newContext({
      baseURL: process.env.E2E_BASE_URL,
    })
    const page = await context.newPage()
    await page.exposeFunction("__criticalMethod", (method: string) => {
      methods.add(method)
    })
    const profile = enabled ? "main" : "unproved"
    const operator = await seed(request, { rootRole: "operator", profile })
    const query = enabled ? "" : "&unproved"
    const invitationRequests: string[] = []
    const observe = (r: import("@playwright/test").Request) => {
      if (
        new URL(r.url()).pathname.includes("/groups/") &&
        new URL(r.url()).pathname.includes("/invitations")
      )
        invitationRequests.push(r.url())
    }
    page.on("request", observe)
    try {
      await open(page, `?admin-group=root${query}`)
      const signedIn = await login(page, operator)
      expect(signedIn.status).toBe("enrollment_required")
      if (signedIn.status !== "enrollment_required")
        throw new Error("operator needs MFA")
      await enrollRequired(page, signedIn.enrollment.token_set)
      expect(
        (await page.evaluate(() => window.ak.admin.capabilities())).invitations
          .enabled
      ).toBe(enabled)
      await page.getByRole("link", { name: "Invitations", exact: true }).click()
      const disabled = page.getByText(
        "Invitations are disabled for this application.",
        { exact: true }
      )
      const invite = page.getByRole("button", { name: "Invite", exact: true })
      if (enabled) {
        await expect(disabled).not.toBeVisible()
        await expect(
          page.getByRole("textbox", { name: "Email", exact: true })
        ).toBeVisible()
        await page
          .getByRole("combobox", { name: "Role", exact: true })
          .selectOption("root:reader")
        await expect(invite).toBeEnabled()
        await invite.click()
        await expect(
          page.getByRole("textbox", { name: "Invitation link", exact: true })
        ).not.toHaveValue("")
      } else {
        await expect(disabled).toBeVisible()
        await expect(invite).toBeDisabled()
        await expect(
          page.getByRole("textbox", { name: "Email", exact: true })
        ).not.toBeVisible()
      }
      // A direct Users URL goes through the same shared feature check.
      await page.goto(`/directory/invitations?admin-users${query}`)
      await expect(page.getByTestId("session-status")).toHaveText(
        "authenticated"
      )
      if (enabled) {
        await expect(invite).toBeEnabled()
        await expect(disabled).not.toBeVisible()
      } else {
        await expect(disabled).toBeVisible()
        await expect(invite).toBeDisabled()
        expect(invitationRequests).toEqual([])
      }
    } finally {
      page.off("request", observe)
      await context.close()
    }
  }
  await info.attach("public-client-invocations", {
    body: JSON.stringify({ methods: [...methods].sort() }),
    contentType: "application/json",
  })
})

test("AK-UI-08: TS contract: group role mutations and API-key/PAT ceilings use the real permission store", async ({
  page,
  request,
}) => {
  const manager = await seed(request)
  const member = await seed(request)
  const groupResponse = await request.post("/__fixture/group", {
    data: { userId: manager.id, role: "manager" },
  })
  expect(groupResponse.status()).toBe(201)
  const group = (await groupResponse.json()) as { id: string }
  const otherResponse = await request.post("/__fixture/group", { data: {} })
  expect(otherResponse.status()).toBe(201)
  const other = (await otherResponse.json()) as { id: string }
  await open(page)
  expect((await login(page, manager)).status).toBe("complete")

  const allowed = await page.evaluate(
    async (group) => ({
      me: await window.ak.client.getPermissions({ groupId: group }),
      admin: await window.ak.admin.permissions(group),
      scope: window.ak.admin.scopeKey,
    }),
    group.id
  )
  expect(allowed.me.permissions).toContain("project:records:read")
  expect(allowed.admin).toEqual(allowed.me)
  expect(allowed.scope).toContain("/auth/v1")
  const membership = await page.evaluate(() =>
    window.ak.client.request<{
      data: { group: { id: string }; role: string }[]
    }>("GET", "/me/groups")
  )
  expect(
    membership.data.some(
      (entry) => entry.group.id === group.id && entry.role === "project:manager"
    )
  ).toBe(true)
  const forbidden = await page.evaluate(async (group) => {
    try {
      await window.ak.admin.listMembers(group)
      return null
    } catch (error) {
      return (error as { status: number }).status
    }
  }, other.id)
  expect(forbidden).toBe(403)
  const declared = await page.evaluate(
    (group) => window.ak.admin.listRoles(group),
    group.id
  )
  expect(
    declared.some(
      (role) =>
        role.name === "project:viewer" &&
        role.permissions.includes("project:records:read")
    )
  ).toBe(true)
  const custom = await page.evaluate(
    (group) =>
      window.ak.admin.createRole(group, {
        name: "critical",
        permissions: ["project:records:read"],
      }),
    group.id
  )
  expect(custom.name).toBe("project:custom-critical")
  const changed = await page.evaluate(
    ({ group, role }) =>
      window.ak.admin.updateRole(group, role, [
        "project:records:read",
        "project:records:write",
      ]),
    { group: group.id, role: custom.name }
  )
  expect(changed.permissions.sort()).toEqual([
    "project:records:read",
    "project:records:write",
  ])
  const readBack = await page.evaluate(
    ({ group, role }) => window.ak.admin.getRole(group, role),
    { group: group.id, role: custom.name }
  )
  expect(readBack.permissions.sort()).toEqual(changed.permissions)
  await page.evaluate(
    ({ group, user, role }) => window.ak.admin.setMemberRole(group, user, role),
    { group: group.id, user: member.id, role: custom.name }
  )
  const members = await page.evaluate(
    (group) => window.ak.admin.listMembers(group),
    group.id
  )
  expect(members.data).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        subject: { kind: "user", id: member.id },
        role: custom.name,
      }),
    ])
  )
  await page.evaluate(
    ({ group, user }) => window.ak.admin.removeMember(group, user),
    { group: group.id, user: member.id }
  )
  expect(
    (
      await page.evaluate(
        (group) => window.ak.admin.listMembers(group),
        group.id
      )
    ).data.some((entry) => entry.subject.id === member.id)
  ).toBe(false)
  await page.evaluate(
    ({ group, role }) => window.ak.admin.deleteRole(group, role),
    { group: group.id, role: custom.name }
  )
  expect(
    (
      await page.evaluate((group) => window.ak.admin.listRoles(group), group.id)
    ).some((role) => role.name === custom.name)
  ).toBe(false)

  const key = await page.evaluate(
    (group) =>
      window.ak.admin.createAPIKey(group, {
        name: "critical-reader",
        role: "project:viewer",
      }),
    group.id
  )
  expect(key.api_key.group_id).toBe(group.id)
  expect(key.secret.length).toBeGreaterThan(20)
  const keys = await page.evaluate(
    (group) => window.ak.admin.listAPIKeys(group),
    group.id
  )
  expect(keys.data.some((entry) => entry.id === key.api_key.id)).toBe(true)
  expect(JSON.stringify(keys)).not.toContain(key.secret)
  const keyRead = await request.get(
    `/auth/v1/me/permissions?group_id=${group.id}`,
    { headers: { Authorization: `Bearer ${key.secret}` } }
  )
  expect(keyRead.status()).toBe(200)
  expect(await keyRead.json()).toMatchObject({
    group_id: group.id,
    permissions: ["project:records:read"],
  })
  await page.evaluate(
    ({ group, id }) => window.ak.admin.revokeAPIKey(group, id),
    { group: group.id, id: key.api_key.id }
  )
  expect(
    (
      await request.get(`/auth/v1/me/permissions?group_id=${group.id}`, {
        headers: { Authorization: `Bearer ${key.secret}` },
      })
    ).status()
  ).toBe(401)

  const pat = await page.evaluate(
    (group) =>
      window.ak.client.createPersonalAccessToken({
        name: "members-reader",
        group_id: group,
        permissions: ["project:members:read"],
      }),
    group.id
  )
  expect(pat.token.owner_user_id).toBe(manager.id)
  expect(pat.token.permissions).toEqual(["project:members:read"])
  const listed = await page.evaluate(() =>
    window.ak.client.listPersonalAccessTokens()
  )
  expect(listed.data.some((entry) => entry.id === pat.token.id)).toBe(true)
  expect(JSON.stringify(listed)).not.toContain(pat.secret)
  expect(
    (
      await request.get(`/auth/v1/groups/${group.id}/members`, {
        headers: { Authorization: `Bearer ${pat.secret}` },
      })
    ).status()
  ).toBe(200)
  expect(
    (
      await request.get("/auth/v1/me", {
        headers: { Authorization: `Bearer ${pat.secret}` },
      })
    ).status()
  ).toBe(403)
  await page.evaluate(
    (id) => window.ak.client.revokePersonalAccessToken(id),
    pat.token.id
  )
  expect(
    (
      await request.get(`/auth/v1/groups/${group.id}/members`, {
        headers: { Authorization: `Bearer ${pat.secret}` },
      })
    ).status()
  ).toBe(401)
})

test("AK-UI-09: TS contract: own-session revocation preserves the caller and records the actual other session", async ({
  browser,
  page,
  request,
}) => {
  const who = await seed(request)
  await open(page)
  expect((await login(page, who)).status).toBe("complete")
  const context = await browser.newContext({
    baseURL: process.env.E2E_BASE_URL,
  })
  try {
    const other = await context.newPage()
    await open(other)
    expect((await login(other, who)).status).toBe("complete")
    const sessions = await page.evaluate(() => window.ak.client.listSessions())
    expect(sessions).toHaveLength(2)
    const otherSession = sessions.find((session) => !session.current)!
    expect(otherSession).toBeTruthy()
    await page.evaluate(
      (id) => window.ak.client.revokeSessions([id]),
      otherSession.id
    )
    expect(
      await page.evaluate(() => window.ak.client.listSessions())
    ).toHaveLength(1)
    const events = await page.evaluate(() =>
      window.ak.client.listSessionEvents({ limit: 50 })
    )
    expect(
      events.data.some(
        (event) =>
          event.kind === "session_revoked" &&
          event.session_id === otherSession.id
      )
    ).toBe(true)
    expect((await login(other, who)).status).toBe("complete")
    expect(
      await page.evaluate(() => window.ak.client.listSessions())
    ).toHaveLength(2)
    await page.evaluate(() => window.ak.client.revokeOtherSessions())
    const after = await page.evaluate(() => window.ak.client.listSessions())
    expect(after).toHaveLength(1)
    expect(after[0].current).toBe(true)
    expect(
      await page.evaluate(() =>
        window.ak.client.request("PATCH", "/me", {
          body: { preferred_language: "en" },
        })
      )
    ).toMatchObject({ id: who.id })
  } finally {
    await context.close()
  }
})

test("AK-UI-10: TS contract: administrator user lifecycle, session containment and retained event reads", async ({
  page,
  request,
  browser,
}) => {
  const operator = await seed(request, { rootRole: "operator" })
  const subject = await seed(request)
  await open(page)
  const signingIn = await login(page, operator)
  expect(signingIn.status).toBe("enrollment_required")
  if (signingIn.status !== "enrollment_required")
    throw new Error("privileged operator did not require MFA")
  await enrollRequired(page, signingIn.enrollment.token_set)
  await page.evaluate(
    (id) => window.ak.admin.setRootRole(id, "root:reader"),
    subject.id
  )
  const rootMembers = await page.evaluate(() =>
    window.ak.admin.listMembers("root")
  )
  expect(
    rootMembers.data.some(
      (entry) => entry.subject.id === subject.id && entry.role === "root:reader"
    )
  ).toBe(true)
  await page.evaluate((id) => window.ak.admin.removeRootRole(id), subject.id)
  const context = await browser.newContext({
    baseURL: process.env.E2E_BASE_URL,
  })
  try {
    const target = await context.newPage()
    await open(target)
    expect((await login(target, subject)).status).toBe("complete")
    expect(
      await page.evaluate(
        (id) => window.ak.admin.listUserSessions(id),
        subject.id
      )
    ).toHaveLength(1)
    await page.evaluate(
      (id) => window.ak.admin.revokeUserSessions(id),
      subject.id
    )
    expect(
      await page.evaluate(
        (id) => window.ak.admin.listUserSessions(id),
        subject.id
      )
    ).toEqual([])
    const history = await page.evaluate(
      (id) => window.ak.admin.listUserSessionEvents(id, { limit: 50 }),
      subject.id
    )
    expect(
      history.data.some((event) => event.kind === "account_sessions_revoked")
    ).toBe(true)
    await page.evaluate(
      (id) => window.ak.admin.banUser(id, { reason: "critical fixture" }),
      subject.id
    )
    const ban = await target.evaluate(async (who) => {
      try {
        return {
          result: await window.ak.client.signInWithPassword({
            identifier: who.email,
            password: who.password,
          }),
        }
      } catch (error) {
        return { status: (error as { status: number }).status }
      }
    }, subject)
    expect(ban.status).toBe(401)
    await page.evaluate((id) => window.ak.admin.unbanUser(id), subject.id)
    expect((await login(target, subject)).status).toBe("complete")
    await page.evaluate((id) => window.ak.admin.deleteUser(id), subject.id)
    const deleted = await target.evaluate(async (who) => {
      try {
        await window.ak.client.signInWithPassword({
          identifier: who.email,
          password: who.password,
        })
        return null
      } catch (error) {
        return (error as { code: string }).code
      }
    }, subject)
    expect(deleted).toBe("account_disabled")
    await page.evaluate((id) => window.ak.admin.restoreUser(id), subject.id)
    expect((await login(target, subject)).status).toBe("complete")
    const log = await page.evaluate(() =>
      window.ak.client.listEvents({ limit: 100 })
    )
    expect(log.events.length).toBeGreaterThan(0)
  } finally {
    await context.close()
  }
})

const reminder = (name: string) =>
  `Changing ${name}'s role does not revoke shared service keys. Review any keys they may possess and replace or revoke them if needed.`

test("AK-UI-19: native group offboarding reminds after access loss, preserves service keys and opens the permitted key inventory", async ({
  page,
  request,
}) => {
  const manager = await seed(request)
  const member = await seed(request)
  const response = await request.post("/__fixture/group", {
    data: { userId: manager.id, role: "manager" },
  })
  expect(response.status()).toBe(201)
  const group = (await response.json()) as { id: string }
  await open(page, `?admin-group=${group.id}`)
  expect((await login(page, manager)).status).toBe("complete")
  const key = await page.evaluate(
    async ({ group, member }) => {
      await window.ak.admin.setMemberRole(group, member, "project:viewer")
      return window.ak.admin.createAPIKey(group, {
        name: "shared-offboarding-worker",
        role: "project:viewer",
      })
    },
    { group: group.id, member: member.id }
  )
  // Re-enter after setup to read real membership, without replacing API responses.
  await page.getByRole("link", { name: "API keys", exact: true }).click()
  await page.getByRole("link", { name: "Members", exact: true }).click()
  const role = page.getByRole("combobox", {
    name: `Role of ${member.username}`,
  })
  await expect(role).toHaveValue("project:viewer")
  await role.selectOption("project:manager")
  await expect(
    page.getByText(`${member.username} now holds Manager.`, { exact: true })
  ).toBeVisible()
  await expect(
    page.getByText(reminder(member.username), { exact: true })
  ).not.toBeVisible()
  await role.selectOption("project:viewer")
  await expect(
    page.getByText(reminder(member.username), { exact: true })
  ).toBeVisible()
  await page.getByRole("button", { name: "Done", exact: true }).click()
  await expect(
    page.getByText(reminder(member.username), { exact: true })
  ).not.toBeVisible()

  const removal = page.getByRole("button", {
    name: `Remove: ${member.username}`,
    exact: true,
  })
  await removal.click()
  const dialog = page.getByRole("alertdialog")
  await expect(
    dialog.getByText(reminder(member.username), { exact: true })
  ).toBeVisible()
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click()
  await expect(role).toHaveValue("project:viewer")
  await expect(
    page.getByText(reminder(member.username), { exact: true })
  ).not.toBeVisible()

  const credentialDeletes: string[] = []
  page.on("request", (r) => {
    if (
      r.method() === "DELETE" &&
      new URL(r.url()).pathname.includes("/api-keys/")
    )
      credentialDeletes.push(new URL(r.url()).pathname)
  })
  await removal.click()
  await dialog.getByRole("button", { name: "Remove", exact: true }).click()
  await expect(
    page.getByText(`${member.username} was removed.`, { exact: true })
  ).toBeVisible()
  await expect(
    page.getByText(reminder(member.username), { exact: true })
  ).toBeVisible()
  expect(
    (
      await page.evaluate((id) => window.ak.admin.listMembers(id), group.id)
    ).data.some((entry) => entry.subject.id === member.id)
  ).toBe(false)
  const permitted = await request.get(
    `/auth/v1/me/permissions?group_id=${group.id}`,
    {
      headers: { Authorization: `Bearer ${key.secret}` },
    }
  )
  expect(permitted.status()).toBe(200)
  expect((await permitted.json()).permissions).toContain("project:records:read")
  await page
    .getByRole("button", { name: "Review service keys", exact: true })
    .click()
  await expect(page).toHaveURL(/\/team\/api-keys$/)
  await expect(
    page.getByText("shared-offboarding-worker", { exact: true })
  ).toBeVisible()
  expect(credentialDeletes).toEqual([])
})

test("AK-UI-20: native account role removal shows a general reminder without inventing a credential destination", async ({
  page,
  request,
}) => {
  const operator = await seed(request, { rootRole: "operator" })
  const subject = await seed(request, { rootRole: "reader" })
  await open(page, "?admin-users")
  const signedIn = await login(page, operator)
  expect(signedIn.status).toBe("enrollment_required")
  if (signedIn.status !== "enrollment_required")
    throw new Error("operator needs MFA")
  await enrollRequired(page, signedIn.enrollment.token_set)
  await page.getByRole("link", { name: subject.username, exact: true }).click()
  const role = page.getByRole("combobox", { name: "Root role", exact: true })
  await expect(role).toHaveValue("root:reader")
  await role.selectOption("")
  await page.getByRole("button", { name: "Save role", exact: true }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(
    dialog.getByText(reminder(subject.username), { exact: true })
  ).toBeVisible()
  await dialog.getByRole("textbox").fill(subject.username)
  await dialog.getByRole("button", { name: "Save role", exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(
    page.getByText(reminder(subject.username), { exact: true })
  ).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Review service keys", exact: true })
  ).not.toBeVisible()
  expect(
    (await page.evaluate((id) => window.ak.admin.getUser(id), subject.id))
      .root_role
  ).toBeNull()
  await page.getByRole("button", { name: "Done", exact: true }).click()
  await expect(
    page.getByText(reminder(subject.username), { exact: true })
  ).not.toBeVisible()
})

test("AK-UI-29: the admin loads another language's words only when shown in it", async ({
  page,
  request,
}) => {
  const operator = await seed(request, { rootRole: "operator" })
  const scripts: string[] = []
  page.on("request", (r) => {
    if (r.resourceType() === "script") scripts.push(new URL(r.url()).pathname)
  })
  await open(page, "?admin-users&admin-language=de")
  expect(
    scripts.filter((path) => /\/(de|es|ja|ko|zh)-[^/]*\.js$/.test(path))
  ).toEqual([])
  const signedIn = await login(page, operator)
  if (signedIn.status !== "enrollment_required")
    throw new Error("operator needs MFA")
  await enrollRequired(page, signedIn.enrollment.token_set)
  await expect(
    page.getByRole("region", { name: "Benutzer", exact: true })
  ).toBeVisible()
  const words = scripts.filter((path) =>
    /\/(de|es|ja|ko|zh)-[^/]*\.js$/.test(path)
  )
  expect(words.length).toBeGreaterThan(0)
  expect(words.every((path) => /\/de-[^/]*\.js$/.test(path))).toBe(true)
})

test("AK-UI-38: UsersAdmin extraGroups manages a user's app-group role declaratively with confirmation and protects unmanaged roles", async ({
  page,
  request,
}) => {
  const operator = await seed(request, { rootRole: "operator" })
  const subject = await seed(request)
  const owner = await seed(request)
  const groupRes = await request.post("/__fixture/group", {
    data: { userId: owner.id, role: "owner" },
  })
  expect(groupRes.status()).toBe(201)
  const group = (await groupRes.json()) as { id: string }

  // Give operator project:manager in this group via the owner's session.
  await open(page)
  expect((await login(page, owner)).status).toBe("complete")
  await page.evaluate(
    ({ groupId, userId }) =>
      window.ak.admin.setMemberRole(groupId, userId, "project:manager"),
    { groupId: group.id, userId: operator.id }
  )
  await page.evaluate(() => window.ak.client.signOut())
  await expect(page.getByTestId("session-status")).toHaveText("anonymous")

  await page.goto(
    `/directory/${subject.id}?admin-users&extra-group=${encodeURIComponent(group.id)}`
  )
  await expect(page.getByTestId("session-status")).toHaveText("anonymous")
  const signedIn = await login(page, operator)
  if (signedIn.status !== "enrollment_required")
    throw new Error("operator needs MFA")
  await enrollRequired(page, signedIn.enrollment.token_set)

  const panel = page.getByRole("region", {
    name: "Project access",
    exact: true,
  })
  await expect(panel).toBeVisible()
  const roleGroup = panel.getByRole("group", {
    name: "Project access",
    exact: true,
  })
  await expect(
    roleGroup.getByRole("button", { name: "None", exact: true })
  ).toHaveAttribute("aria-pressed", "true")

  // Grant project:manager through the confirmation dialog (with confirmNote).
  await roleGroup.getByRole("button", { name: "Manager", exact: true }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(
    dialog.getByText(`Change Project access for ${subject.username}?`, {
      exact: true,
    })
  ).toBeVisible()
  await expect(
    dialog.getByText("Managers can invite and remove project members.", {
      exact: true,
    })
  ).toBeVisible()
  await dialog.getByRole("button", { name: "Save role", exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(
    panel.getByText(`${subject.username} now holds Manager.`, { exact: true })
  ).toBeVisible()
  await expect(
    roleGroup.getByRole("button", { name: "Manager", exact: true })
  ).toHaveAttribute("aria-pressed", "true")
  const afterGrant = await page.evaluate(
    ({ groupId, userId }) => window.ak.admin.listMembers(groupId, { userId }),
    { groupId: group.id, userId: subject.id }
  )
  expect(afterGrant.data.find((m) => m.subject.id === subject.id)?.role).toBe(
    "project:manager"
  )

  // Remove the role back to None.
  await roleGroup.getByRole("button", { name: "None", exact: true }).click()
  await dialog.getByRole("button", { name: "Save role", exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(
    panel.getByText(
      `${subject.username} holds no role in Project access now.`,
      {
        exact: true,
      }
    )
  ).toBeVisible()
  const afterRemove = await page.evaluate(
    ({ groupId, userId }) => window.ak.admin.listMembers(groupId, { userId }),
    { groupId: group.id, userId: subject.id }
  )
  expect(
    afterRemove.data.find((m) => m.subject.id === subject.id)
  ).toBeUndefined()

  // Unmanaged role (project:owner) is shown read-only instead of being editable.
  await page.goto(
    `/directory/${owner.id}?admin-users&extra-group=${encodeURIComponent(group.id)}`
  )
  const ownerPanel = page.getByRole("region", {
    name: "Project access",
    exact: true,
  })
  await expect(
    ownerPanel.getByText("Currently holds Owner, which is not managed here.", {
      exact: true,
    })
  ).toBeVisible()
  await expect(ownerPanel.getByRole("group")).toHaveCount(0)
})

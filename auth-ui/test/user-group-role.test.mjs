import assert from "node:assert/strict"
import test from "node:test"
import {
  applyGroupRoleChange,
  resolveGroupRoleChoices,
} from "../src/admin/user-group-role-lib.ts"

const catalog = [
  {
    name: "app:moderator",
    grants: [],
    permissions: ["app:content:moderate"],
    custom: false,
    requires_mfa: true,
    created_at: null,
    updated_at: null,
  },
  {
    name: "app:publisher",
    grants: [],
    permissions: ["app:content:publish"],
    custom: false,
    requires_mfa: false,
    created_at: null,
    updated_at: null,
  },
]

test("resolveGroupRoleChoices builds explicit allowlist with custom labels and confirmNotes", () => {
  const resolved = resolveGroupRoleChoices(
    {
      noneLabel: "No content role",
      roles: [
        {
          role: "app:moderator",
          label: "Moderator",
          description: "Opens the moderation queue",
          confirmNote: "Moderator requires 2FA.",
        },
        {
          role: "app:publisher",
          label: "Publisher",
        },
      ],
    },
    null,
    catalog,
    "None",
    "Default MFA note"
  )

  assert.equal(resolved.unmanaged, false)
  assert.equal(resolved.currentChoice?.role, null)
  assert.equal(resolved.currentChoice?.label, "No content role")
  assert.deepEqual(resolved.choices, [
    { role: null, label: "No content role" },
    {
      role: "app:moderator",
      label: "Moderator",
      description: "Opens the moderation queue",
      confirmNote: "Moderator requires 2FA.",
    },
    {
      role: "app:publisher",
      label: "Publisher",
      description: undefined,
      confirmNote: undefined,
    },
  ])
})

test("resolveGroupRoleChoices falls back to catalog requires_mfa note when confirmNote omitted", () => {
  const resolved = resolveGroupRoleChoices(
    {
      roles: [{ role: "app:moderator" }, { role: "app:publisher" }],
    },
    "app:publisher",
    catalog,
    "None",
    "This role requires two-factor authentication."
  )

  assert.equal(resolved.unmanaged, false)
  assert.equal(resolved.currentChoice?.role, "app:publisher")
  assert.equal(resolved.currentChoice?.label, "Publisher")
  assert.equal(
    resolved.choices.find((c) => c.role === "app:moderator")?.confirmNote,
    "This role requires two-factor authentication."
  )
  assert.equal(
    resolved.choices.find((c) => c.role === "app:publisher")?.confirmNote,
    undefined
  )
})

test("resolveGroupRoleChoices marks roles outside explicit allowlist as unmanaged", () => {
  const resolved = resolveGroupRoleChoices(
    {
      roles: [{ role: "app:moderator" }, { role: "app:publisher" }],
    },
    "app:owner",
    catalog,
    "None",
    "Requires 2FA"
  )

  assert.equal(resolved.unmanaged, true)
  assert.equal(resolved.currentChoice, null)
})

test("resolveGroupRoleChoices discovers roles from catalog when config.roles is omitted", () => {
  const resolved = resolveGroupRoleChoices(
    {},
    "app:custom-legacy",
    catalog,
    "None",
    "Requires 2FA"
  )

  assert.equal(resolved.unmanaged, false)
  assert.equal(resolved.currentChoice?.role, "app:custom-legacy")
  assert.deepEqual(
    resolved.choices.map((c) => c.role),
    [null, "app:custom-legacy", "app:moderator", "app:publisher"]
  )
  assert.equal(
    resolved.choices.find((c) => c.role === "app:moderator")?.confirmNote,
    "Requires 2FA"
  )
})

test("resolveGroupRoleChoices omits None choice when allowRemove is false", () => {
  const resolved = resolveGroupRoleChoices(
    {
      allowRemove: false,
      roles: [{ role: "app:moderator" }, { role: "app:publisher" }],
    },
    "app:publisher",
    catalog,
    "None",
    "Requires 2FA"
  )

  assert.deepEqual(
    resolved.choices.map((c) => c.role),
    ["app:moderator", "app:publisher"]
  )
})

test("applyGroupRoleChange grants, switches, and removes roles when current role matches", async () => {
  let heldRole = null
  const ops = []
  const client = {
    async listMembers(group, query) {
      ops.push(["list", group, query.userId])
      return {
        data: heldRole
          ? [{ subject: { kind: "user", id: query.userId }, role: heldRole }]
          : [],
        next_cursor: null,
      }
    },
    async setMemberRole(group, userId, role) {
      ops.push(["set", group, userId, role])
      heldRole = role
      return { subject: { kind: "user", id: userId }, role }
    },
    async removeMember(group, userId) {
      ops.push(["remove", group, userId])
      heldRole = null
    },
  }

  // Grant from none -> moderator
  assert.deepEqual(
    await applyGroupRoleChange(client, "app_1", "u_1", null, "app:moderator"),
    { status: "updated", role: "app:moderator" }
  )
  // Switch moderator -> publisher
  assert.deepEqual(
    await applyGroupRoleChange(
      client,
      "app_1",
      "u_1",
      "app:moderator",
      "app:publisher"
    ),
    { status: "updated", role: "app:publisher" }
  )
  // Remove publisher -> null
  assert.deepEqual(
    await applyGroupRoleChange(client, "app_1", "u_1", "app:publisher", null),
    { status: "updated", role: null }
  )

  assert.deepEqual(ops, [
    ["list", "app_1", "u_1"],
    ["set", "app_1", "u_1", "app:moderator"],
    ["list", "app_1", "u_1"],
    ["set", "app_1", "u_1", "app:publisher"],
    ["list", "app_1", "u_1"],
    ["remove", "app_1", "u_1"],
  ])
})

test("applyGroupRoleChange detects stale role conflict and skips write", async () => {
  let mutated = false
  const client = {
    async listMembers(_group, query) {
      return {
        data: [
          { subject: { kind: "user", id: query.userId }, role: "app:moderator" },
        ],
        next_cursor: null,
      }
    },
    async setMemberRole() {
      mutated = true
      throw new Error("should not call setMemberRole on conflict")
    },
    async removeMember() {
      mutated = true
      throw new Error("should not call removeMember on conflict")
    },
  }

  const res = await applyGroupRoleChange(
    client,
    "app_1",
    "u_1",
    "app:publisher",
    null
  )
  assert.deepEqual(res, { status: "conflict", held: "app:moderator" })
  assert.equal(mutated, false)
})

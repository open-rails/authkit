import type { GroupRole } from "../client/generated/wire.ts"
import type { AdminClient } from "./client.ts"
import { roleTitle } from "./roles-lib.ts"

export interface UserGroupRoleOption {
  /** Canonical AuthKit role name in the group, e.g. `"app:moderator"`. */
  role: string
  /** Display label; defaults to `roleTitle(role)`. */
  label?: string
  /** Optional short description for this role option. */
  description?: string
  /** Optional note displayed inside the confirmation dialog when granting this role. */
  confirmNote?: string
}

export interface UserGroupRoleConfig {
  /** AuthKit group ID (e.g. an app or channel group). */
  group: string
  /** Section heading for this group's role panel. */
  label: string
  /** Optional section description. */
  description?: string
  /**
   * Explicit selectable roles for this group. When provided, only these roles
   * (plus removal unless `allowRemove` is false) can be selected; if the user
   * holds another role in this group, it is shown read-only instead of being
   * overwritten. When omitted, all roles from `listRoles(group)` are offered.
   */
  roles?: readonly UserGroupRoleOption[]
  /** Label for the unassigned ("no role") choice; defaults to the locale's "None". */
  noneLabel?: string
  /** Whether the admin can remove the user's membership in this group. Default `true`. */
  allowRemove?: boolean
  /** Confirmation style before saving a change. Default `"dialog"`. */
  confirm?: "dialog" | "typed"
}

export interface ResolvedGroupRoleChoice {
  role: string | null
  label: string
  description?: string
  confirmNote?: string
}

export interface ResolvedGroupRoleState {
  choices: ResolvedGroupRoleChoice[]
  currentChoice: ResolvedGroupRoleChoice | null
  /** True when `config.roles` is declared and the user holds a role outside it. */
  unmanaged: boolean
}

export function resolveGroupRoleChoices(
  config: Pick<UserGroupRoleConfig, "roles" | "noneLabel" | "allowRemove">,
  currentRole: string | null,
  catalogRoles: readonly GroupRole[],
  defaultNoneLabel: string,
  defaultMfaNote: string
): ResolvedGroupRoleState {
  const catalogByName = new Map(catalogRoles.map((r) => [r.name, r]))
  const allowRemove = config.allowRemove !== false
  const noneChoice: ResolvedGroupRoleChoice = {
    role: null,
    label: config.noneLabel ?? defaultNoneLabel,
  }

  let roleChoices: ResolvedGroupRoleChoice[]
  let unmanaged = false

  if (config.roles) {
    roleChoices = config.roles.map((opt) => ({
      role: opt.role,
      label: opt.label ?? roleTitle(opt.role),
      description: opt.description,
      confirmNote:
        opt.confirmNote ??
        (catalogByName.get(opt.role)?.requires_mfa
          ? defaultMfaNote
          : undefined),
    }))
    unmanaged =
      currentRole !== null &&
      !roleChoices.some((choice) => choice.role === currentRole)
  } else {
    const names = new Set<string>()
    roleChoices = []
    for (const r of catalogRoles) {
      names.add(r.name)
      roleChoices.push({
        role: r.name,
        label: roleTitle(r.name),
        confirmNote: r.requires_mfa ? defaultMfaNote : undefined,
      })
    }
    if (currentRole !== null && !names.has(currentRole)) {
      roleChoices.unshift({
        role: currentRole,
        label: roleTitle(currentRole),
      })
    }
  }

  const choices = allowRemove ? [noneChoice, ...roleChoices] : roleChoices
  const currentChoice =
    choices.find((choice) => choice.role === currentRole) ??
    (currentRole === null ? noneChoice : null)

  return { choices, currentChoice, unmanaged }
}

export type GroupRoleClient = Pick<
  AdminClient,
  "listMembers" | "setMemberRole" | "removeMember"
>

export type GroupRoleChangeResult =
  | { status: "updated"; role: string | null }
  | { status: "conflict"; held: string | null }

/**
 * Re-reads the user's current role in `group` right before writing so a
 * concurrent role change is never silently overwritten or removed.
 */
export async function applyGroupRoleChange(
  client: GroupRoleClient,
  group: string,
  userId: string,
  expectedRole: string | null,
  nextRole: string | null
): Promise<GroupRoleChangeResult> {
  const latest = await client.listMembers(group, { userId })
  const held = latest.data.find((m) => m.subject.id === userId)?.role ?? null
  if (held !== expectedRole) {
    return { status: "conflict", held }
  }
  if (nextRole) {
    await client.setMemberRole(group, userId, nextRole)
  } else {
    await client.removeMember(group, userId)
  }
  return { status: "updated", role: nextRole }
}

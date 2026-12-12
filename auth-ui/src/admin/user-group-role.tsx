import { useMemo, useState } from "react"

import { Notice } from "../components/account/shared.tsx"
import { Button } from "../ui/button.tsx"
import { useAccessWith } from "./access.ts"
import { useAdmin } from "./context.ts"
import { useAdminMessages } from "./i18n.ts"
import { useLoad } from "./load.ts"
import {
  Body,
  ConfirmDialog,
  ErrorText,
  Loading,
  Section,
  TypedConfirm,
} from "./parts.tsx"
import { roleTitle } from "./roles-lib.ts"
import { AdminRoot, type AdminProps } from "./root.tsx"
import {
  applyGroupRoleChange,
  resolveGroupRoleChoices,
  type ResolvedGroupRoleChoice,
  type UserGroupRoleConfig,
} from "./user-group-role-lib.ts"
import { useActions } from "./write.ts"

export interface UserGroupRolePanelProps
  extends Omit<AdminProps, "basePath" | "navigation">, UserGroupRoleConfig {
  /** Target user ID. */
  userId: string
  /** Display name used in confirmation dialogs and status feedback. */
  userName?: string
  /** When true (e.g. a deleted account), renders read-only. */
  readOnly?: boolean
  /** Optional callback invoked after a role change succeeds. */
  onChanged?: (role: string | null) => void
}

/**
 * Declarative role panel for managing one user's membership role in any
 * AuthKit group (such as an app or channel group). Handles permission checks,
 * current-role loading, confirmation dialog, stale-role conflict checks,
 * step-up guard integration, and inline feedback.
 */
export function UserGroupRolePanel({
  group,
  label,
  description,
  roles,
  noneLabel,
  allowRemove,
  confirm,
  userId,
  userName,
  readOnly,
  onChanged,
  ...adminProps
}: UserGroupRolePanelProps) {
  return (
    <AdminRoot {...adminProps} basePath="/">
      <UserGroupRoleSection
        group={group}
        label={label}
        description={description}
        roles={roles}
        noneLabel={noneLabel}
        allowRemove={allowRemove}
        confirm={confirm}
        userId={userId}
        userName={userName}
        readOnly={readOnly}
        onChanged={onChanged}
      />
    </AdminRoot>
  )
}

export function UserGroupRoleSection({
  group,
  label,
  description,
  roles,
  noneLabel,
  allowRemove,
  confirm = "dialog",
  userId,
  userName,
  readOnly = false,
  onChanged,
}: UserGroupRoleConfig & {
  userId: string
  userName?: string
  readOnly?: boolean
  onChanged?: (role: string | null) => void
}) {
  const { t } = useAdminMessages()
  const { client } = useAdmin()
  const displayName = userName || userId
  const access = useAccessWith(client, group)
  const canRead = access.status === "ready" && access.members.read
  const canManage = canRead && access.members.manage && !readOnly

  const member = useLoad(
    canRead ? `${client.scopeKey}:member:${group}:${userId}` : null,
    (signal) => client.listMembers(group, { userId }, signal)
  )
  const needsCatalog =
    canRead &&
    access.roles.read &&
    (!roles || roles.some((r) => !r.confirmNote))
  const catalog = useLoad(
    needsCatalog ? `${client.scopeKey}:roles:${group}` : null,
    (signal) => client.listRoles(group, signal)
  )

  const current: string | null | undefined = member.data
    ? (member.data.data.find((m) => m.subject.id === userId)?.role ?? null)
    : undefined

  // Preserved across close so dialog copy holds steady while fading out.
  const [target, setTarget] = useState<{
    from: ResolvedGroupRoleChoice
    to: ResolvedGroupRoleChoice
  } | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [status, setStatus] = useState("")
  const [conflict, setConflict] = useState<string | null>(null)

  const actions = useActions(
    `authkit.group-role:${group}:${userId}`,
    {
      change: (d: {
        expectedRole: string | null
        nextRole: string | null
        nextLabel: string
      }) =>
        applyGroupRoleChange(client, group, userId, d.expectedRole, d.nextRole),
    },
    (_kind, result, data) => {
      setConfirmOpen(false)
      if (result.status === "conflict") {
        setStatus("")
        setConflict(t("users.groupRoleChanged"))
        member.reload()
        return
      }
      setConflict(null)
      setStatus(
        data.nextRole
          ? t("users.roleChanged", { name: displayName, role: data.nextLabel })
          : t("users.groupRoleRemoved", { name: displayName, label })
      )
      member.reload()
      onChanged?.(data.nextRole)
    }
  )

  const resolved = useMemo(
    () =>
      resolveGroupRoleChoices(
        { roles, noneLabel, allowRemove },
        current ?? null,
        catalog.data ?? [],
        t("users.roleNone"),
        t("users.groupRoleRequiresMfa")
      ),
    [roles, noneLabel, allowRemove, current, catalog.data, t]
  )

  if (access.status === "loading") return null
  if (access.status === "error") {
    return (
      <Section
        title={label}
        description={description}
        data-slot="user-group-role-panel"
        data-group={group}
      >
        <Body>
          <ErrorText error={access.error} onRetry={access.reload} />
        </Body>
      </Section>
    )
  }
  if (!access.members.read) return null

  const loading = member.loading || (!roles && catalog.loading)
  const loadError = member.error ?? (!roles ? catalog.error : null)
  const editable = canManage && current !== undefined && !resolved.unmanaged
  const descriptions = resolved.choices.filter((c) => Boolean(c.description))

  const confirmTitle = t("users.groupRoleConfirmTitle", {
    label,
    name: displayName,
  })
  const confirmDescription = target
    ? t("users.roleConfirmDescription", {
        from: target.from.label,
        to: target.to.label,
      })
    : ""
  const onConfirm = () => {
    if (!target || current === undefined) return
    void actions.run("change", {
      expectedRole: current,
      nextRole: target.to.role,
      nextLabel: target.to.label,
    })
  }

  return (
    <Section
      title={label}
      description={description}
      data-slot="user-group-role-panel"
      data-group={group}
    >
      {loading ? (
        <Loading rows={1} />
      ) : loadError ? (
        <Body>
          <ErrorText
            error={loadError}
            onRetry={() => {
              member.reload()
              if (!roles) catalog.reload()
            }}
          />
        </Body>
      ) : (
        <Body className="gap-3">
          {resolved.unmanaged && current ? (
            <p className="text-sm text-muted-foreground">
              {t("users.groupRoleOther", { role: roleTitle(current) })}
            </p>
          ) : (
            <div
              className="flex flex-wrap gap-2"
              role="group"
              aria-label={label}
            >
              {resolved.choices.map((choice) => {
                const selected = current === choice.role
                return (
                  <Button
                    key={choice.role ?? "__none__"}
                    type="button"
                    size="sm"
                    variant={selected ? "default" : "outline"}
                    aria-pressed={selected}
                    disabled={!editable || actions.busy || selected}
                    onClick={() => {
                      if (!resolved.currentChoice) return
                      actions.clear()
                      setStatus("")
                      setConflict(null)
                      setTarget({ from: resolved.currentChoice, to: choice })
                      setConfirmOpen(true)
                    }}
                  >
                    {choice.label}
                  </Button>
                )
              })}
            </div>
          )}
          {!resolved.unmanaged && descriptions.length > 0 && (
            <dl className="grid gap-1 text-xs text-muted-foreground">
              {descriptions.map((choice) => (
                <div key={choice.role ?? "__none__"} className="flex gap-1.5">
                  <dt className="font-medium text-foreground">
                    {choice.label}:
                  </dt>
                  <dd>{choice.description}</dd>
                </div>
              ))}
            </dl>
          )}
          {!canManage && !resolved.unmanaged && (
            <p className="text-xs text-muted-foreground">
              {t("common.readOnly")}
            </p>
          )}
          {conflict && <Notice tone="error">{conflict}</Notice>}
          {!confirmOpen && <ErrorText error={actions.error} />}
          {status && !conflict && !actions.error && (
            <Notice tone="success">{status}</Notice>
          )}
        </Body>
      )}
      {confirm === "typed" ? (
        <TypedConfirm
          open={confirmOpen}
          onOpenChange={(o) => !actions.busy && setConfirmOpen(o)}
          title={confirmTitle}
          description={confirmDescription}
          word={displayName}
          confirmLabel={t("users.roleSave")}
          busy={actions.busy}
          onConfirm={onConfirm}
        >
          {target?.to.confirmNote && (
            <p className="text-sm text-muted-foreground">
              {target.to.confirmNote}
            </p>
          )}
          <ErrorText error={actions.error} />
        </TypedConfirm>
      ) : (
        <ConfirmDialog
          open={confirmOpen}
          onOpenChange={(o) => !actions.busy && setConfirmOpen(o)}
          title={confirmTitle}
          description={confirmDescription}
          confirmLabel={t("users.roleSave")}
          busy={actions.busy}
          onConfirm={onConfirm}
        >
          {target?.to.confirmNote && (
            <p className="text-sm text-muted-foreground">
              {target.to.confirmNote}
            </p>
          )}
          <ErrorText error={actions.error} />
        </ConfirmDialog>
      )}
    </Section>
  )
}

import { AuthKitError, transportFailure } from "../client/errors.ts"
import { en } from "../locales/en.ts"

type Widen<T> = {
  [K in keyof T]: T[K] extends string ? string : Widen<T[K]>
}

/** The complete message tree; English is the reference shape. */
export type AuthUiMessages = Widen<typeof en>

type DeepPartial<T> = {
  [K in keyof T]?: T[K] extends string ? string : DeepPartial<T[K]>
}

/** A locale bundle or host override: any subset of the tree. */
export type AuthUiMessageBundle = DeepPartial<AuthUiMessages>

type Paths<T, P extends string = ""> = {
  [K in keyof T & string]: T[K] extends string
    ? `${P}${K}`
    : Paths<T[K], `${P}${K}.`>
}[keyof T & string]

/** Dotted key of any message, e.g. `signIn.title`. */
export type MessageKey = Paths<AuthUiMessages>

export type MessageVars = Record<string, string | number>

/**
 * Host translation hook. Receives the bare key (`signIn.title`,
 * `errors.rate_limited`); return nothing or the key itself to use ours.
 */
export type AuthUiTranslate = (
  key: string,
  vars?: MessageVars
) => string | null | undefined

/** Types a locale bundle or override against the message tree. */
export function defineMessages(
  bundle: AuthUiMessageBundle
): AuthUiMessageBundle {
  return bundle
}

export const defaultMessages: AuthUiMessages = en

type Tree = { [key: string]: string | Tree }

function mergeInto(target: Tree, source: Tree): Tree {
  const out: Tree = { ...target }
  for (const [key, value] of Object.entries(source)) {
    if (value === undefined || value === null) continue
    const current = out[key]
    if (typeof value === "string") {
      if (value !== "") out[key] = value
    } else if (typeof current === "object") {
      out[key] = mergeInto(current, value)
    } else {
      out[key] = mergeInto({}, value)
    }
  }
  return out
}

// Refusals that may state a time, each with the message that says it.
const TIMED = [
  ["rate_limited", "rate_limited_in"],
  ["user_banned", "user_banned_until"],
] as const

/** Layers bundles over English; later bundles win, missing keys fall back. */
export function resolveMessages(
  bundles?: AuthUiMessageBundle | readonly AuthUiMessageBundle[]
): AuthUiMessages {
  const list = bundles ? (Array.isArray(bundles) ? bundles : [bundles]) : []
  let tree = en as unknown as Tree
  for (const bundle of list) {
    tree = mergeInto(tree, bundle as Tree)
    for (const [code, timed] of TIMED) {
      const own = bundle.errors?.[code]
      // A host's own words win over ours in another language.
      if (own && !bundle.errors?.[timed])
        tree = mergeInto(tree, { errors: { [timed]: own } })
    }
  }
  return tree as unknown as AuthUiMessages
}

export function interpolate(template: string, vars?: MessageVars): string {
  if (!vars) return template
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    name in vars ? String(vars[name]) : match
  )
}

function lookup(messages: AuthUiMessages, key: string): string | undefined {
  let node: unknown = messages
  for (const part of key.split(".")) {
    if (!node || typeof node !== "object") return undefined
    node = (node as Tree)[part]
  }
  return typeof node === "string" ? node : undefined
}

export interface Translator {
  messages: AuthUiMessages
  /** Active language tag supplied to `AuthUiProvider` or `AdminRoot`, if any. */
  language?: string
  /** Host translation override, preserved across nested providers. */
  hostT?: AuthUiTranslate
  t(key: MessageKey, vars?: MessageVars): string
  /** Message for an AuthKit error, error code, or thrown value. */
  error(error: unknown, vars?: MessageVars): string
}

function errorCode(error: unknown): string | undefined {
  if (typeof error === "string") return error
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code: unknown }).code
    if (typeof code === "string") return code
  }
  return undefined
}

// The message AuthKit itself sent with a code this bundle doesn't know.
function serverMessage(error: unknown): string | undefined {
  if (!(error instanceof AuthKitError) || error.status === 0) return undefined
  if (error.type === "local" || error.code === "unknown_error") return undefined
  return error.message || undefined
}

function waitTime(seconds: unknown, language?: string): string | undefined {
  if (typeof seconds !== "number" || seconds <= 0 || !language) return undefined
  const [value, unit] =
    seconds <= 90
      ? [seconds, "second"]
      : seconds <= 90 * 60
        ? [seconds / 60, "minute"]
        : [seconds / 3600, "hour"]
  try {
    return new Intl.NumberFormat(language.replace("_", "-"), {
      style: "unit",
      unit,
      unitDisplay: "long",
    }).format(Math.ceil(value))
  } catch {
    return undefined // not a language tag
  }
}

function dateTime(iso: unknown, language?: string): string | undefined {
  if (typeof iso !== "string" || !language) return undefined
  try {
    return new Intl.DateTimeFormat(language.replace("_", "-"), {
      dateStyle: "long",
      timeStyle: "short",
    }).format(new Date(iso))
  } catch {
    return undefined // not a language tag, or not a date
  }
}

export function createTranslator(
  messages: AuthUiMessages,
  hostT?: AuthUiTranslate,
  language?: string
): Translator {
  const host = (key: string, vars?: MessageVars): string | undefined => {
    const hosted = hostT?.(key, vars)
    return hosted && hosted !== key ? hosted : undefined
  }
  const translate = (key: string, vars?: MessageVars): string | undefined => {
    const hosted = host(key, vars)
    if (hosted) return hosted
    const own = lookup(messages, key)
    return own === undefined ? undefined : interpolate(own, vars)
  }
  // The time is written in the language of the sentence that holds it.
  const timed = (code: string, vars: MessageVars, metadata?: MessageVars) => {
    const key = TIMED.find(([plain]) => plain === code)?.[1]
    if (!key) return undefined
    const say = (from: typeof host, lang?: string) => {
      const time =
        key === "rate_limited_in"
          ? waitTime(metadata?.retry_after_seconds, lang)
          : dateTime(metadata?.until, lang)
      return time && from(`errors.${key}`, { ...vars, time })
    }
    const english = messages.errors[key] === en.errors[key]
    return (
      say(host, language) ??
      host(`errors.${code}`, vars) ??
      say(translate, english ? "en" : language)
    )
  }
  return {
    messages,
    language,
    hostT,
    t: (key, vars) => translate(key, vars) ?? key,
    error(error, vars) {
      const code = transportFailure(error) ?? errorCode(error)
      if (code && code !== "generic") {
        const metadata =
          error && typeof error === "object" && "metadata" in error
            ? (error as { metadata?: MessageVars }).metadata
            : undefined
        const all = { ...metadata, ...vars }
        const message =
          timed(code, all, metadata) || translate(`errors.${code}`, all)
        if (message) return message
      }
      return (
        serverMessage(error) ??
        translate("errors.generic", vars) ??
        messages.errors.generic
      )
    },
  }
}

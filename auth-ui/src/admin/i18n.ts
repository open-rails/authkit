import { useEffect, useMemo, useState } from "react"

import { useMessages } from "../i18n/context.ts"
import {
  createTranslator,
  resolveMessages,
  type AuthUiMessageBundle,
  type MessageKey,
  type MessageVars,
  type Translator,
} from "../i18n/messages.ts"
import { en } from "./locales/en.ts"

type Widen<T> = {
  [K in keyof T]: T[K] extends string ? string : Widen<T[K]>
}
type DeepPartial<T> = {
  [K in keyof T]?: T[K] extends string ? string : DeepPartial<T[K]>
}
type Paths<T, P extends string = ""> = {
  [K in keyof T & string]: T[K] extends string
    ? `${P}${K}`
    : Paths<T[K], `${P}${K}.`>
}[keyof T & string]

/** The admin components' words; English is the reference shape. */
export type AdminMessageTree = Widen<typeof en>
export type AdminMessageKey = Paths<AdminMessageTree>

/**
 * Overrides for the admin components: their own words under `admin`, and
 * any of auth-ui's (`errors`, `common`, …).
 */
export type AdminMessageBundle = AuthUiMessageBundle & {
  admin?: DeepPartial<AdminMessageTree>
}

type Locale = readonly [AuthUiMessageBundle, AdminMessageTree]

// Each language's words load when an admin component first asks for it.
const LOCALES: Record<string, () => Promise<Locale>> = {
  de: () =>
    Promise.all([import("../locales/de.ts"), import("./locales/de.ts")]).then(
      ([main, admin]) => [main.de, admin.de] as const
    ),
  es: () =>
    Promise.all([import("../locales/es.ts"), import("./locales/es.ts")]).then(
      ([main, admin]) => [main.es, admin.es] as const
    ),
  ja: () =>
    Promise.all([import("../locales/ja.ts"), import("./locales/ja.ts")]).then(
      ([main, admin]) => [main.ja, admin.ja] as const
    ),
  ko: () =>
    Promise.all([import("../locales/ko.ts"), import("./locales/ko.ts")]).then(
      ([main, admin]) => [main.ko, admin.ko] as const
    ),
  zh: () =>
    Promise.all([import("../locales/zh.ts"), import("./locales/zh.ts")]).then(
      ([main, admin]) => [main.zh, admin.zh] as const
    ),
}
const ENGLISH: Locale = [{}, en]

/** The languages the admin components ship words for. */
export const ADMIN_LANGUAGES = ["en", ...Object.keys(LOCALES)]

const loaded = new Map<string, Locale | null>()
const loading = new Map<string, Promise<void>>()

const code = (language?: string) =>
  language ? language.toLowerCase().split(/[-_]/)[0] : undefined

// The language's words, and whether they are still loading; a language
// that failed to load falls back to the surrounding words.
function useLocale(language?: string): {
  locale: Locale | undefined
  pending: boolean
} {
  const lang = code(language)
  const load = lang === undefined ? undefined : LOCALES[lang]
  const [, settled] = useState(0)
  useEffect(() => {
    if (!lang || !load || loaded.has(lang)) return
    let live = true
    let wait = loading.get(lang)
    if (!wait) {
      wait = load().then(
        (locale) => void loaded.set(lang, locale),
        () => void loaded.set(lang, null)
      )
      loading.set(lang, wait)
    }
    void wait.then(() => live && settled((n) => n + 1))
    return () => {
      live = false
    }
  }, [lang, load])
  if (lang === "en") return { locale: ENGLISH, pending: false }
  if (!lang || !load) return { locale: undefined, pending: false }
  const locale = loaded.get(lang)
  return { locale: locale ?? undefined, pending: locale === undefined }
}

// auth-ui's words (the language's bundle, else the surrounding provider's)
// with the admin tree under `admin`, then the host's overrides. pending:
// the language's words are still loading.
export function useAdminTranslator(
  language?: string,
  messages?: AdminMessageBundle | readonly AdminMessageBundle[]
): { translator: Translator; pending: boolean } {
  const host = useMessages()
  const { locale, pending } = useLocale(language)
  const translator = useMemo(() => {
    const overrides = messages
      ? Array.isArray(messages)
        ? messages
        : [messages as AdminMessageBundle]
      : []
    const bundles = [
      locale ? locale[0] : host.messages,
      { admin: en },
      locale ? { admin: locale[1] } : {},
      ...overrides,
    ] as AuthUiMessageBundle[]
    return createTranslator(resolveMessages(bundles))
  }, [host, locale, messages])
  return { translator, pending }
}

export type AdminTranslator = {
  t(key: AdminMessageKey, vars?: MessageVars): string
  error(error: unknown, vars?: MessageVars): string
}

export function useAdminMessages(): AdminTranslator {
  const translator = useMessages()
  return useMemo(
    () => ({
      t: (key, vars) => translator.t(`admin.${key}` as MessageKey, vars),
      error: translator.error,
    }),
    [translator]
  )
}

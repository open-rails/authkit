import { useEffect, useMemo, useState } from "react"

import { useMessages } from "../i18n/context.ts"
import { loadMainLocale, normalizeLanguage } from "../i18n/locales.ts"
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

const ADMIN_LOCALE_LOADERS: Record<string, () => Promise<AdminMessageTree>> = {
  de: () => import("./locales/de.ts").then((m) => m.de),
  es: () => import("./locales/es.ts").then((m) => m.es),
  ja: () => import("./locales/ja.ts").then((m) => m.ja),
  ko: () => import("./locales/ko.ts").then((m) => m.ko),
  zh: () => import("./locales/zh.ts").then((m) => m.zh),
}

// Each language's words load when an admin component first asks for it.
const loadLocale = (lang: string): Promise<Locale> =>
  Promise.all([loadMainLocale(lang), ADMIN_LOCALE_LOADERS[lang]()]).then(
    ([main, admin]) => [main ?? {}, admin] as const
  )

const ENGLISH: Locale = [{}, en]

/** The languages the admin components ship words for. */
export const ADMIN_LANGUAGES = ["en", ...Object.keys(ADMIN_LOCALE_LOADERS)]

const loaded = new Map<string, Locale>()
const loading = new Map<string, Promise<Locale | null>>()

// The language's words, and whether they are still loading; a language
// that failed to load falls back to the surrounding words.
function useLocale(language?: string): {
  locale: Locale | undefined
  pending: boolean
} {
  const lang = normalizeLanguage(language)
  const supported = lang !== undefined && lang in ADMIN_LOCALE_LOADERS
  const [, settled] = useState(0)
  const [failedLang, setFailedLang] = useState<string | null>(null)
  useEffect(() => {
    if (!lang || !supported || loaded.has(lang)) return
    let live = true
    let wait = loading.get(lang)
    if (!wait) {
      wait = loadLocale(lang)
        .then((locale) => {
          loaded.set(lang, locale)
          return locale
        })
        .catch(() => null)
        .finally(() => {
          loading.delete(lang)
        })
      loading.set(lang, wait)
    }
    void wait.then((res) => {
      if (!live) return
      if (res === null) setFailedLang(lang)
      settled((n) => n + 1)
    })
    return () => {
      live = false
    }
  }, [lang, supported])
  if (lang === "en") return { locale: ENGLISH, pending: false }
  if (!lang || !supported) return { locale: undefined, pending: false }
  const locale = loaded.get(lang)
  return { locale, pending: locale === undefined && failedLang !== lang }
}

// auth-ui's words (the language's bundle, else the surrounding provider's)
// with the admin tree under `admin`, then the host's overrides. pending:
// the language's words are still loading.
export function useAdminTranslator(
  language?: string,
  messages?: AdminMessageBundle | readonly AdminMessageBundle[]
): { translator: Translator; pending: boolean } {
  const host = useMessages()
  const effectiveLanguage = language ?? host.language
  const { locale, pending } = useLocale(effectiveLanguage)
  const translator = useMemo(() => {
    const overrides = messages
      ? Array.isArray(messages)
        ? messages
        : [messages as AdminMessageBundle]
      : []
    const bundles = [
      language && locale ? locale[0] : host.messages,
      { admin: en },
      locale ? { admin: locale[1] } : {},
      ...overrides,
    ] as AuthUiMessageBundle[]
    return createTranslator(
      resolveMessages(bundles),
      host.hostT,
      effectiveLanguage
    )
  }, [host, language, effectiveLanguage, locale, messages])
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

import { useEffect, useState } from "react"

import type { AuthUiMessageBundle } from "./messages.ts"

const MAIN_LOCALES: Record<string, () => Promise<AuthUiMessageBundle>> = {
  de: () => import("../locales/de.ts").then((m) => m.de),
  es: () => import("../locales/es.ts").then((m) => m.es),
  ja: () => import("../locales/ja.ts").then((m) => m.ja),
  ko: () => import("../locales/ko.ts").then((m) => m.ko),
  zh: () => import("../locales/zh.ts").then((m) => m.zh),
}

/** The languages auth-ui ships built-in translations for. */
export const SUPPORTED_LANGUAGES = ["en", ...Object.keys(MAIN_LOCALES)] as const

const loaded = new Map<string, AuthUiMessageBundle>()
const loading = new Map<string, Promise<AuthUiMessageBundle | null>>()

export const normalizeLanguage = (language?: string): string | undefined =>
  language ? language.toLowerCase().split(/[-_]/)[0] : undefined

export function loadMainLocale(
  language?: string
): Promise<AuthUiMessageBundle | null> {
  const lang = normalizeLanguage(language)
  if (!lang || lang === "en") return Promise.resolve({})
  const hit = loaded.get(lang)
  if (hit) return Promise.resolve(hit)
  const load = MAIN_LOCALES[lang]
  if (!load) return Promise.resolve(null)
  let wait = loading.get(lang)
  if (!wait) {
    wait = load()
      .then((bundle) => {
        loaded.set(lang, bundle)
        return bundle
      })
      .catch(() => null)
      .finally(() => {
        loading.delete(lang)
      })
    loading.set(lang, wait)
  }
  return wait
}

export function getLoadedMainLocale(
  language?: string
): AuthUiMessageBundle | undefined {
  const lang = normalizeLanguage(language)
  if (!lang) return undefined
  if (lang === "en") return {}
  return loaded.get(lang)
}

/** Lazily loads the built-in auth-ui locale bundle for `language`. */
export function useMainLocale(language?: string): {
  bundle: AuthUiMessageBundle | undefined
  pending: boolean
} {
  const lang = normalizeLanguage(language)
  const supported = lang !== undefined && lang in MAIN_LOCALES
  const [, setTick] = useState(0)
  const [failedLang, setFailedLang] = useState<string | null>(null)

  useEffect(() => {
    if (!lang || !supported || loaded.has(lang)) return
    let live = true
    void loadMainLocale(lang).then((res) => {
      if (!live) return
      if (res === null) setFailedLang(lang)
      setTick((n) => n + 1)
    })
    return () => {
      live = false
    }
  }, [lang, supported])

  if (!lang || lang === "en") return { bundle: undefined, pending: false }
  if (!supported) return { bundle: undefined, pending: false }
  const hit = loaded.get(lang)
  return {
    bundle: hit,
    pending: hit === undefined && failedLang !== lang,
  }
}

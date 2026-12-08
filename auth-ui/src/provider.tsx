import { useMemo, type ReactNode } from "react"

import type { AuthUiAppearance } from "./appearance.ts"
import { MessagesContext } from "./i18n/context.ts"
import { useMainLocale } from "./i18n/locales.ts"
import {
  createTranslator,
  resolveMessages,
  type AuthUiMessageBundle,
  type AuthUiTranslate,
} from "./i18n/messages.ts"
import { AppearanceContext } from "./scope-context.ts"

export interface AuthUiProviderProps {
  appearance?: AuthUiAppearance
  /**
   * Built-in language code (`en`, `de`, `es`, `ja`, `ko`, `zh`, or regional tags
   * like `ja-JP`). Loaded lazily and layered beneath `messages`.
   */
  language?: string
  /** Locale bundle(s) layered over English (and `language`); later entries win. */
  messages?: AuthUiMessageBundle | readonly AuthUiMessageBundle[]
  /** Host translation hook, consulted before the bundles. */
  t?: AuthUiTranslate
  children?: ReactNode
}

/** Renders no DOM; surfaces create their own styling roots. */
export function AuthUiProvider({
  appearance,
  language,
  messages,
  t,
  children,
}: AuthUiProviderProps) {
  const { bundle } = useMainLocale(language)
  const translator = useMemo(() => {
    const overrides = messages
      ? Array.isArray(messages)
        ? messages
        : [messages as AuthUiMessageBundle]
      : []
    const bundles = bundle ? [bundle, ...overrides] : overrides
    return createTranslator(resolveMessages(bundles), t, language)
  }, [bundle, messages, t, language])
  return (
    <AppearanceContext.Provider value={appearance}>
      <MessagesContext.Provider value={translator}>
        {children}
      </MessagesContext.Provider>
    </AppearanceContext.Provider>
  )
}

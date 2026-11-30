// Styled AuthKit UI. The first styling root to mount installs the isolated
// stylesheet; `./styles.css` is the same sheet for SSR or manual loading.

export { AuthUiProvider, type AuthUiProviderProps } from "./provider.tsx"
export { AuthUiRoot } from "./scope.tsx"
export type {
  AuthUiAppearance,
  AuthUiTheme,
  AuthUiVariables,
} from "./appearance.ts"
export {
  createTranslator,
  defaultMessages,
  defineMessages,
  interpolate,
  resolveMessages,
  useMessages,
  type AuthUiMessageBundle,
  type AuthUiMessages,
  type AuthUiTranslate,
  type MessageKey,
  type MessageVars,
  type Translator,
} from "./i18n/index.ts"
export * from "./components/sign-in/index.ts"
export * from "./components/account/index.ts"
export * from "./components/contact-proof/index.ts"

export {
  NotificationInbox,
  NotificationBell,
  type NotificationInboxProps,
  type NotificationBellProps,
} from "./components/notifications.tsx"

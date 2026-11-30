import { createContext, useContext, type CSSProperties } from "react"

import {
  appearanceStyle,
  appearanceTheme,
  type AuthUiAppearance,
  type AuthUiTheme,
} from "./appearance.ts"
import { useAuthUiStyles } from "./styles.ts"

export const AppearanceContext = createContext<AuthUiAppearance | undefined>(
  undefined
)

export interface ScopeProps {
  className: string
  "data-authui-theme": AuthUiTheme
  style?: CSSProperties
}

/**
 * Props that make an element a styling root; portals carry them too. A
 * dialog's portal passes install false: its backdrop installs the sheet when
 * it opens, so a closed dialog adds none.
 */
export function useScopeProps(install = true): ScopeProps {
  useAuthUiStyles(install)
  const appearance = useContext(AppearanceContext)
  return {
    className: "authui",
    "data-authui-theme": appearanceTheme(appearance),
    style: appearanceStyle(appearance),
  }
}

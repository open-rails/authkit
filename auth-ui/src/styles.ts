// The isolated stylesheet, installed when the first styling root mounts: an
// import of the package, or of a helper from it, adds no CSS to the page.
import { useInsertionEffect } from "react"

import "./styles.css"

// The build writes the stylesheet here (tooling/css).
const STYLESHEET: string = "__AUTH_UI_STYLESHEET__"
const ID = "openrails-auth-ui-styles"

let installed = false

function install() {
  if (installed || typeof document === "undefined") return
  installed = true
  let style = document.getElementById(ID)
  if (!style) {
    style = document.createElement("style")
    style.id = ID
    ;(document.head || document.documentElement).appendChild(style)
  }
  if (style.textContent !== STYLESHEET) style.textContent = STYLESHEET
}

/** Installs the stylesheet before a styling root's first paint. */
export function useAuthUiStyles(enabled = true) {
  useInsertionEffect(() => {
    if (enabled) install()
  }, [enabled])
}

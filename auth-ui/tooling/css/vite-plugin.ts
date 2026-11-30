import type { Plugin } from "vite"

import { isolateCss } from "./isolate.ts"

const PLACEHOLDER = '"__AUTH_UI_STYLESHEET__"'

/**
 * Isolates the emitted stylesheet and writes it into src/styles.ts, which
 * installs it when the first styling root mounts. The emitted stylesheet
 * stays available for SSR or manual loading.
 */
export function authUiCssPlugin(): Plugin {
  return {
    name: "openrails-auth-ui-css",
    enforce: "post",
    async generateBundle(_options, bundle) {
      const stylesheet = Object.values(bundle).find(
        (item) => item.type === "asset" && item.fileName.endsWith(".css")
      )
      if (!stylesheet || stylesheet.type !== "asset") {
        throw new Error("auth-ui build did not emit a stylesheet")
      }
      const css = await isolateCss(String(stylesheet.source))
      stylesheet.source = css

      let found = 0
      for (const item of Object.values(bundle)) {
        if (item.type !== "chunk") continue
        const parts = item.code.split(PLACEHOLDER)
        found += parts.length - 1
        item.code = parts.join(JSON.stringify(css))
      }
      if (found !== 1)
        throw new Error(
          `auth-ui build: the stylesheet placeholder appears ${found} times, want 1`
        )
    },
  }
}

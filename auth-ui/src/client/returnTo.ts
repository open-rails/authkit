// Mirrors authhttp sanitizeReturnTo: only an app-relative path survives.
export function safeReturnTo(
  value: string | null | undefined,
  origin?: string
): string | null {
  const raw = value?.trim()
  if (!raw) return null
  if (/[\\\r\n\t]/.test(raw)) return null
  const base = origin ?? globalThis.location?.origin ?? "http://localhost"
  try {
    const baseUrl = new URL(base)
    const url = new URL(raw, baseUrl)
    if (url.origin !== baseUrl.origin) return null
    if (!url.pathname.startsWith("/") || url.pathname.startsWith("//"))
      return null
    const out = `${url.pathname}${url.search}${url.hash}`
    if (!out.startsWith("/") || out.startsWith("//")) return null
    return out
  } catch {
    return null
  }
}

// Only http(s) URLs survive for external links and images.
export function safeHttpUrl(value: string | null | undefined): string | null {
  const raw = value?.trim()
  if (!raw) return null
  try {
    const url = new URL(raw)
    if (url.protocol !== "https:" && url.protocol !== "http:") return null
    return url.toString()
  } catch {
    return null
  }
}

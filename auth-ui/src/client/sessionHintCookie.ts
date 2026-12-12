// Non-HttpOnly presence hint cookies set by AuthKit alongside the HttpOnly
// refresh cookie. They carry no secret and let same-origin browser clients
// skip anonymous cold-boot POST /token probes when no session exists.

export const SESSION_HINT_COOKIE = "authkit_session"
export const HOST_SESSION_HINT_COOKIE = "__Host-authkit_session"

export function isSameOriginUrl(
  baseUrl: string,
  loc: Pick<Location, "href" | "origin"> | null | undefined = typeof window !==
  "undefined"
    ? window.location
    : null
): boolean {
  if (!loc?.href || !loc.origin || loc.origin === "null") return false
  try {
    return new URL(baseUrl, loc.href).origin === loc.origin
  } catch {
    return false
  }
}

export function hasSessionHintCookie(
  cookieString: string | null | undefined = typeof document !== "undefined"
    ? document.cookie
    : null
): boolean {
  if (!cookieString) return false
  for (const part of cookieString.split(";")) {
    const eq = part.indexOf("=")
    if (eq === -1) continue
    const name = part.slice(0, eq).trim()
    const value = part.slice(eq + 1).trim()
    if (
      value !== "" &&
      (name === HOST_SESSION_HINT_COOKIE || name === SESSION_HINT_COOKIE)
    ) {
      return true
    }
  }
  return false
}

export function clearSessionHintCookie(
  doc: { cookie: string } | null | undefined = typeof document !== "undefined"
    ? document
    : null,
  secure: boolean = typeof window !== "undefined" &&
    window.location?.protocol === "https:"
): void {
  if (!doc) return
  try {
    doc.cookie =
      `${SESSION_HINT_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax` +
      (secure ? "; Secure" : "")
    if (secure) {
      doc.cookie = `${HOST_SESSION_HINT_COOKIE}=; Path=/; Max-Age=0; Secure; SameSite=Lax`
    }
  } catch {
    // cookie jar unavailable
  }
}

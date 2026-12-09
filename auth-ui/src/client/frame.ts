// Whether this page has any ancestor frame of another origin.
export function inCrossOriginFrame(): boolean {
  if (typeof window === "undefined") return false
  const origin = window.location.origin
  let current: Window = window
  const seen = new Set<Window>([current])
  while (current.parent && current.parent !== current) {
    const parent = current.parent
    try {
      if (parent.location.origin !== origin) return true
    } catch {
      return true
    }
    if (seen.has(parent)) break
    seen.add(parent)
    current = parent
  }
  return false
}

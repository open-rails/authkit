import { useEffect, useRef } from "react"

// Calls onWake when the page is shown again, regains focus or comes back
// online. A tab switch fires several of these; one call answers the burst.
export function useWake(onWake: () => void, enabled = true) {
  const latest = useRef(onWake)
  useEffect(() => {
    latest.current = onWake
  })
  useEffect(() => {
    if (!enabled || typeof window === "undefined") return
    let last = -Infinity
    const wake = () => {
      if (document.visibilityState === "hidden") return
      const now = performance.now()
      if (now - last < 1000) return
      last = now
      latest.current()
    }
    document.addEventListener("visibilitychange", wake)
    window.addEventListener("focus", wake)
    window.addEventListener("online", wake)
    return () => {
      document.removeEventListener("visibilitychange", wake)
      window.removeEventListener("focus", wake)
      window.removeEventListener("online", wake)
    }
  }, [enabled])
}

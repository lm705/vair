import { useRef } from 'react'
import type { PointerEvent } from 'react'
import { useEvent } from './useEvent'

export type LongPress = ReturnType<typeof useLongPress>

// The touch stand-in for a right click: holding for half a second opens the
// same menu at the finger. A phone has no context menu gesture of its own, so
// the menu of a tab was unreachable there. Only touch pointers arm it — a mouse
// still uses the real right click, and holding the button down to drag must not
// pop a menu. Any real movement cancels it so a drag stays a drag.
export function useLongPress() {
  const timer = useRef<number | null>(null)
  const from = useRef<{ x: number; y: number } | null>(null)
  // Set when a long press opened a menu. The click that arrives on release must
  // be swallowed, or the same gesture would also switch tab / select the row
  // behind the menu it just opened.
  const fired = useRef(false)
  const consume = useEvent(() => {
    if (!fired.current) return false
    fired.current = false
    return true
  })
  const cancel = useEvent(() => {
    if (timer.current !== null) {
      clearTimeout(timer.current)
      timer.current = null
    }
    from.current = null
  })
  const begin = useEvent((e: PointerEvent, fire: (x: number, y: number) => void) => {
    if (e.pointerType !== 'touch') return
    cancel()
    fired.current = false // a fresh gesture never inherits the last one's flag
    const x = e.clientX
    const y = e.clientY
    from.current = { x, y }
    timer.current = window.setTimeout(() => {
      timer.current = null
      from.current = null
      fired.current = true
      fire(x, y)
    }, 500)
  })
  const move = useEvent((e: PointerEvent) => {
    const f = from.current
    if (!f) return
    if (Math.abs(e.clientX - f.x) > 8 || Math.abs(e.clientY - f.y) > 8) cancel()
  })
  // Attached to anything that arms a long press, so the timer can never outlive
  // the gesture that started it.
  const cancelProps = useRef({
    onPointerMove: move,
    onPointerUp: cancel,
    onPointerCancel: cancel,
    onPointerLeave: cancel,
  }).current
  return { begin, consume, cancelProps }
}

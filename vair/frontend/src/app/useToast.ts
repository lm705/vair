import { useRef, useState } from 'react'
import { useEvent } from './useEvent'
import type { ToastAction } from './types'

export type ToastState = { text: string; fade: boolean; action?: ToastAction }

// The notification at the bottom: visible for about 1.4 s, then a 0.45 s fade.
// One with an action (the "Undo" after a delete) stays 8 s: long enough to
// reach it. ms is for one that comes by itself, when nobody is waiting for it.
export function useToast() {
  const [toast, setToast] = useState<ToastState | null>(null)
  const timer = useRef(0)
  const showToast = useEvent((text: string, action?: ToastAction, ms = action ? 8000 : 1400) => {
    if (timer.current) window.clearTimeout(timer.current)
    setToast({ text, fade: false, action })
    timer.current = window.setTimeout(
      () => {
        setToast((t) => (t ? { ...t, fade: true } : t))
        timer.current = window.setTimeout(() => setToast(null), 460)
      },
      ms,
    )
  })
  const closeToast = useEvent(() => {
    if (timer.current) window.clearTimeout(timer.current)
    setToast(null)
  })
  return { toast, showToast, closeToast }
}

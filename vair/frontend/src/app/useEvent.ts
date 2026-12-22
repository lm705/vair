import { useCallback, useEffect, useRef } from 'react'
import { Events } from '@wailsio/runtime'

// useEvent is a function that stays the same from render to render and always
// runs the latest one it was given. A component behind memo can be handed it
// without being drawn again for it, and a handler set up once still sees the
// state of now — what the main window kept a ref per value for.
export function useEvent<A extends any[], R>(fn: (...args: A) => R): (...args: A) => R {
  const latest = useRef(fn)
  latest.current = fn
  return useCallback((...args: A) => latest.current(...args), [])
}

// useWailsEvent hears one of the program's events for as long as the component
// is there. `e.data` is { tab, payload } as core/events.go sends it.
export function useWailsEvent(name: string, fn: (e: any) => void) {
  const run = useEvent(fn)
  useEffect(() => {
    const off = Events.On(name, run)
    return () => {
      if (typeof off === 'function') off()
    }
  }, [name, run])
}

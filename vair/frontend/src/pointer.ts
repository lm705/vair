import { useEffect, useState } from 'react'

// useCoarsePointer follows the same media query the stylesheet uses, live: the
// row height has to change at the moment the buttons inside it do, or they
// stand out of their rows (a tablet folding its keyboard away, a page whose
// touch emulation is switched on after it loaded).
export function useCoarsePointer(): boolean {
  const q = '(pointer: coarse)'
  const [coarse, setCoarse] = useState(() => typeof window !== 'undefined' && !!window.matchMedia?.(q).matches)
  useEffect(() => {
    const m = window.matchMedia?.(q)
    if (!m) return
    const update = () => setCoarse(m.matches)
    update()
    m.addEventListener('change', update)
    return () => m.removeEventListener('change', update)
  }, [])
  return coarse
}

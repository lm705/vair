import { useEffect } from 'react'

// useCloseOnClick closes a menu at the next click anywhere, its own items
// included. `opened` is what it was opened with: opened anew, it waits anew —
// and past the click that opened it.
export function useCloseOnClick(close: () => void, opened: unknown) {
  useEffect(() => {
    const id = setTimeout(() => document.addEventListener('click', close, { once: true }), 10)
    return () => {
      clearTimeout(id)
      document.removeEventListener('click', close)
    }
  }, [close, opened])
}

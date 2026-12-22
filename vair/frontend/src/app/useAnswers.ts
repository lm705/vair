import { useRef } from 'react'
import { useEvent } from './useEvent'

// useAnswers takes the answers to one question the window keeps asking of the
// program — how many rows, which subscriptions — and drops the ones that come
// too late: `of` is what it is asked about (a view, a tab), and once that has
// changed, or a newer answer is in, an older one would only put back what was
// there before.
export function useAnswers(of: unknown) {
  const now = useRef(of)
  now.current = of
  const asked = useRef(0)
  const taken = useRef(0)
  return useEvent(<T,>(answer: Promise<T>, take: (v: T) => void) => {
    const about = now.current
    const n = ++asked.current
    answer.then((v) => {
      if (about !== now.current || n < taken.current) return
      taken.current = n
      take(v)
    })
  }) as <T>(answer: Promise<T>, take: (v: T) => void) => void
}

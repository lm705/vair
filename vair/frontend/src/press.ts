import type { KeyboardEvent } from 'react'

// pressable is a row that works as a button: a click, or Enter or Space while
// it has the focus.
export const pressable = (act: () => void) => ({
  role: 'button',
  tabIndex: 0,
  onClick: act,
  onKeyDown: (e: KeyboardEvent) => {
    // Not a key pressed on a button inside the row.
    if (e.target !== e.currentTarget || (e.key !== 'Enter' && e.key !== ' ')) return
    e.preventDefault()
    act()
  },
})

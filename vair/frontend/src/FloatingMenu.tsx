import { useEffect, useLayoutEffect, useRef, useState } from 'react'

// menuFromKeyboard is set by whatever opens a menu from a key press, so the
// menu that opens puts the first item under the keyboard. Read once, on mount.
let menuFromKeyboard = false
export const openMenuFromKeyboard = (yes: boolean) => {
  menuFromKeyboard = yes
}

// The items a keyboard walks: every kind of menu entry, less the ones that are
// switched off.
const MENU_ITEMS = '.ctx-menu-item, .tab-dd-item'
const menuItems = (root: HTMLElement | null) =>
  [...(root?.querySelectorAll<HTMLElement>(MENU_ITEMS) ?? [])].filter(
    (el) => !el.classList.contains('disabled') && el.getAttribute('aria-disabled') !== 'true',
  )

// FloatingMenu positions a fixed pop-up at (x, y) but never outside the window.
//
// A menu opened by right-clicking near the right or bottom edge used to be drawn
// past the frame, and the further into the corner the click was, the more of the
// menu went with it — the last items, which are the destructive ones, ended up
// unreachable. Measured after mount rather than guessed from a fixed width,
// because the menus differ in size and the row menu grows with the selection.
//
// useLayoutEffect, not useEffect: it runs before the browser paints, so the
// corrected position is the first one drawn and there is no visible jump.
export default function FloatingMenu({
  x,
  y,
  className,
  children,
  onClose,
}: {
  x: number
  y: number
  className: string
  children: React.ReactNode
  onClose?: () => void
}) {
  const ref = useRef<HTMLDivElement | null>(null)
  const [pos, setPos] = useState({ left: x, top: y })
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const gap = 6 // never flush against the frame
    const { width, height } = el.getBoundingClientRect()
    setPos({
      left: Math.max(gap, Math.min(x, window.innerWidth - width - gap)),
      top: Math.max(gap, Math.min(y, window.innerHeight - height - gap)),
    })
  }, [x, y])
  // Menus were mouse-only: the items were plain divs no key could reach. Each
  // render marks them as menu items a script can focus, the menu takes the
  // focus when it opens, and gives it back to where it was when it closes —
  // unless whatever the item opened has taken it.
  useLayoutEffect(() => {
    for (const el of menuItems(ref.current)) {
      if (!el.hasAttribute('role')) el.setAttribute('role', 'menuitem')
      if (!el.hasAttribute('tabindex')) el.tabIndex = -1
    }
  })
  useEffect(() => {
    const back = document.activeElement as HTMLElement | null
    const first = menuFromKeyboard ? menuItems(ref.current)[0] : null
    menuFromKeyboard = false
    ;(first || ref.current)?.focus({ preventScroll: true })
    return () => {
      const now = document.activeElement
      if ((!now || now === document.body) && back?.isConnected) back.focus({ preventScroll: true })
    }
  }, [])
  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const list = menuItems(ref.current)
    const i = list.indexOf(document.activeElement as HTMLElement)
    let next = -1
    switch (e.key) {
      case 'ArrowDown':
        next = i < 0 ? 0 : (i + 1) % list.length
        break
      case 'ArrowUp':
        next = i < 0 ? list.length - 1 : (i - 1 + list.length) % list.length
        break
      case 'Home':
        next = 0
        break
      case 'End':
        next = list.length - 1
        break
      case 'Enter':
      case ' ':
        if (i >= 0) {
          e.preventDefault()
          list[i].click()
        }
        return
      case 'Escape':
      case 'Tab':
        if (e.key === 'Escape') e.preventDefault()
        onClose?.()
        return
      default:
        return
    }
    if (!list.length) return
    e.preventDefault()
    e.stopPropagation()
    list[next].focus({ preventScroll: true })
  }
  return (
    <div
      ref={ref}
      role="menu"
      tabIndex={-1}
      className={className}
      style={{ left: pos.left, top: pos.top }}
      onKeyDown={onKeyDown}
    >
      {children}
    </div>
  )
}

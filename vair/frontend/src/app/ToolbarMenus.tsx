import { useEffect } from 'react'
import type { MouseEvent } from 'react'
import FloatingMenu from '../FloatingMenu'
import { PROTOS } from '../tablefilter'
import type { Anchor } from './Toolbar'
import { useCloseOnClick } from './useCloseOnClick'

// The tab strip's drop-down list, when it is folded into one button.
export function TabListMenu({ at, tabs, activeTab, onPick, onClose }: {
  at: Anchor
  tabs: any[]
  activeTab: string
  onPick: (id: string) => void
  onClose: () => void
}) {
  useCloseOnClick(onClose, at)
  return (
    <FloatingMenu className="tab-dd-menu" x={at.x} y={at.y} onClose={onClose}>
      {tabs.map((tb) => (
        <div
          key={tb.id}
          className={'tab-dd-item' + (tb.id === activeTab ? ' active' : '')}
          onClick={() => {
            onPick(tb.id)
            onClose()
          }}
        >
          {tb.name}
        </div>
      ))}
    </FloatingMenu>
  )
}

// The type filter. A click picks one type and closes the list; Ctrl+click adds
// or removes one and leaves it open, so several can be picked in a row.
export function TypeMenu({ at, protos, setProtos, onClose }: {
  at: Anchor
  protos: string[]
  setProtos: (p: string[]) => void
  onClose: () => void
}) {
  // Closed by a click OUTSIDE it: one inside must survive.
  useEffect(() => {
    const close = (e: globalThis.MouseEvent) => {
      const t = e.target as HTMLElement | null
      if (t?.closest('.proto-dd-menu') || t?.closest('#proto-dd-trigger')) return
      onClose()
    }
    const id = setTimeout(() => document.addEventListener('click', close), 10)
    return () => {
      clearTimeout(id)
      document.removeEventListener('click', close)
    }
  }, [at, onClose])
  const pick = (e: MouseEvent, val: string) => {
    if (e.ctrlKey || e.metaKey) {
      setProtos(protos.includes(val) ? protos.filter((x) => x !== val) : [...protos, val])
      return
    }
    setProtos([val])
    onClose()
  }
  return (
    <FloatingMenu className="tab-dd-menu proto-dd-menu" x={at.x} y={at.y} onClose={onClose}>
      <div
        className={'tab-dd-item' + (protos.length === 0 ? ' active' : '')}
        onClick={() => {
          setProtos([])
          onClose()
        }}
      >
        all
      </div>
      {PROTOS.map(([label, val]) => (
        <div
          key={val}
          className={'tab-dd-item' + (protos.includes(val) ? ' active' : '')}
          onClick={(e) => pick(e, val)}
        >
          {label}
        </div>
      ))}
    </FloatingMenu>
  )
}

import { useState, useRef, useLayoutEffect, useEffect } from 'react'

// The "i" button beside the mode selector. It is the app's standard info mark
// (the same .hint-i used everywhere) and opens the app's .hint-pop popover —
// placed under the mark and pulled back inside the window the same way the
// setting hints are. Inside: tabs for proxy / tun and the same EN|RU
// toggle the setting hints use. Content only; no app state is touched.

type Mode = 'proxy' | 'tun'
type Lang = 'ru' | 'en'

const INFO: Record<Lang, Record<Mode, string>> = {
  ru: {
    proxy:
      'Самый лёгкий режим, без драйвера и прав администратора. Vair поднимает локальный прокси и прописывает его в системе — через VPN идут только программы, которые системный прокси слушают (браузеры и те, что на него настроены); остальные работают напрямую.',
    tun:
      'Весь трафик всех программ заходит в виртуальный сетевой адаптер, и sing-box внутри для каждого соединения решает: вести через VPN или напрямую — по режиму маршрутизации и вашим правилам.\n\nЛовит всё, даже программы со своим DNS или прямым IP.',
  },
  en: {
    proxy:
      'The lightest mode, with no driver and no administrator rights. Vair runs a local proxy and sets it as the system proxy — only programs that use the system proxy (browsers and apps set to it) go through the VPN; the rest run directly.',
    tun:
      'All traffic from every program enters a virtual network adapter, and sing-box inside decides per connection: through the VPN or direct — by the routing mode and your rules.\n\nIt catches everything, even programs with their own DNS or a hardcoded IP.',
  },
}

export default function ModeInfo({ lang }: { lang: string }) {
  const btn = useRef<HTMLButtonElement>(null)
  const pop = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const [tab, setTab] = useState<Mode>('proxy')
  // The language the text is read in. Starts at the interface language and
  // returns to it when that changes — the same rule the setting-hint toggle has.
  const [l, setL] = useState<Lang>(lang === 'ru' ? 'ru' : 'en')
  useEffect(() => setL(lang === 'ru' ? 'ru' : 'en'), [lang])

  const [anchor, setAnchor] = useState({ x: 0, y: 0 })
  const [pos, setPos] = useState({ x: 0, y: 0 })

  const openAt = () => {
    const r = btn.current?.getBoundingClientRect()
    const a = r ? { x: r.left, y: r.bottom + 6 } : { x: 8, y: 8 }
    setAnchor(a)
    setPos(a)
    setOpen(true)
  }

  // Keep the popover inside the window once it has mounted — right/left and
  // below/above — exactly as HintPopover does.
  useLayoutEffect(() => {
    if (!open) return
    const el = pop.current
    if (!el) return
    const r = el.getBoundingClientRect()
    let nx = anchor.x
    let ny = anchor.y
    if (nx + r.width > window.innerWidth - 8) nx = Math.max(8, window.innerWidth - r.width - 8)
    if (ny + r.height > window.innerHeight - 8) ny = Math.max(8, anchor.y - r.height - 26)
    if (nx !== pos.x || ny !== pos.y) setPos({ x: nx, y: ny })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, anchor, tab, l])

  useEffect(() => {
    if (!open) return
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    window.addEventListener('keydown', esc)
    return () => window.removeEventListener('keydown', esc)
  }, [open])

  return (
    <>
      <button
        ref={btn}
        type="button"
        className="hint-i"
        title={l === 'ru' ? 'Как работают режимы' : 'How the modes work'}
        aria-label={l === 'ru' ? 'Как работают режимы' : 'How the modes work'}
        onClick={() => (open ? setOpen(false) : openAt())}
      >
        i
      </button>
      {open ? (
        <>
          <div className="hint-veil" onMouseDown={() => setOpen(false)} />
          <div
            ref={pop}
            className="hint-pop mode-info-pop"
            role="dialog"
            style={{ left: pos.x, top: pos.y }}
            onMouseDown={(e) => e.stopPropagation()}
          >
            <div className="hint-pop-head">
              <span className="bgroup mi-tabs">
                {(['proxy', 'tun'] as Mode[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={'mi-tab' + (tab === m ? ' on' : '')}
                    onClick={() => setTab(m)}
                  >
                    {m}
                  </button>
                ))}
              </span>
              <span className="bgroup">
                <button type="button" className={'hint-lang' + (l === 'en' ? ' on' : '')} onClick={() => setL('en')}>
                  EN
                </button>
                <button type="button" className={'hint-lang' + (l === 'ru' ? ' on' : '')} onClick={() => setL('ru')}>
                  RU
                </button>
              </span>
              <button type="button" className="hint-pop-x" aria-label="close" onClick={() => setOpen(false)}>
                ×
              </button>
            </div>
            <div className="hint-pop-body mode-info-body">{INFO[l][tab]}</div>
          </div>
        </>
      ) : null}
    </>
  )
}

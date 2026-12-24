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
      'Vair запускает на этом компьютере локальный прокси и записывает его в системную настройку прокси, если это не выключено в настройках. Виртуальный сетевой адаптер не создаётся, права администратора не нужны.\n\nЧерез VPN идут программы, которые используют системный прокси, — браузеры и многие другие, а также те, где этот прокси указан вручную. Остальные программы в VPN не попадают: они работают напрямую или, если включён PROXY Kill-switch, не выходят в интернет.',
    tun:
      'Трафик программ идёт через виртуальный сетевой адаптер. Для каждого соединения sing-box решает, вести его через VPN или напрямую, — по режиму маршрутизации и вашим правилам.\n\nНастраивать программы не нужно: режим работает и для тех, что не используют системный прокси, обращаются к своему DNS-серверу или сразу к IP-адресу. Для создания адаптера нужны права администратора или служба Vair.',
  },
  en: {
    proxy:
      'Vair runs a local proxy on this computer and writes it into the system proxy setting, unless that is switched off in Settings. No virtual network adapter is made, and no administrator rights are needed.\n\nThe programs that use the system proxy — browsers and many others — go through the VPN, and so do those where you set this proxy yourself. The rest do not: they connect directly or, with PROXY Kill-switch on, not at all.',
    tun:
      'The traffic of programs goes through a virtual network adapter. sing-box decides for each connection whether it goes through the VPN or direct — by the routing mode and your rules.\n\nPrograms need no setting up: the mode works for those that do not use the system proxy, ask a DNS server of their own or connect to an IP address at once. Making the adapter takes administrator rights or the Vair service.',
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
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      e.preventDefault() // see HintPopover
      setOpen(false)
    }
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

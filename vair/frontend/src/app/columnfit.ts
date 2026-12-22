import { useLayoutEffect, useRef, useState } from 'react'
import { useEvent } from './useEvent'

// One list of columns, and the browser does the arithmetic.
//
// The whole layout is one string of grid tracks (--cols), read by the header
// and by every row, so they cannot drift apart and there is nothing to keep in
// step. A table wider than the window scrolls sideways; no column is given up
// for room.
//
// Floors are in ch — the width of a "0" in the current font — so they follow
// the interface font-size setting instead of going stale with it. ACTIONS is
// as wide as its buttons, in either form. The floors of NAME and HOST are
// written in the stylesheet, where the narrow layout can lower them, and are
// read back here so the track and the fit check never disagree.
const COLSPEC: { cls: string; floor: number; floorVar?: string }[] = [
  { cls: 'ci', floor: 4 },
  { cls: 'cpr', floor: 8 },
  { cls: 'cn', floor: 15, floorVar: '--cn-floor' },
  { cls: 'ch', floor: 13, floorVar: '--ch-floor' },
  { cls: 'ct', floor: 10.5 },
  { cls: 'cs', floor: 10 },
  { cls: 'cp2', floor: 9.5 },
  { cls: 'cst', floor: 10.5 },
  { cls: 'csp', floor: 11.5 },
  { cls: 'cip', floor: 14 },
  { cls: 'ca', floor: 18 },
]
// NAME's and HOST's own widths, in characters, until one is dragged.
const NAME_CH = 22
const HOST_CH = 19
// The exit IP column: an IPv4 address and its country.
const EXIT_CH = 17

export type FitInput = {
  tab: string
  total: number
  loading: boolean
  lang: string
  fontSize: number | undefined
  connStatus: string | undefined
  connRaw: string | undefined
  order: string[] // the tab's columns in its order
  hidden: Set<string>
  handCh: Record<string, number> // widths dragged by hand, in ch
}

// useColumnFit measures the columns and writes their widths to the page:
// --cols, --row-w, --sbw and the sizes of the chips. It answers with the two
// things a drag of a column's border has to tell it, and with refit, which
// works NAME's share of the window out again.
export function useColumnFit(p: FitInput) {
  const colSig = p.order.join(',') + '|' + Array.from(p.hidden).join(',') + '|' + JSON.stringify(p.handCh)
  // The widths each view's columns were measured at: see sig below.
  const wRef = useRef<Record<string, number>>({})
  const widthsBySigRef = useRef<Map<string, Record<string, number>>>(new Map())
  const sigRef = useRef('')
  // NAME takes what the other columns leave of the window. That share is
  // worked out again when the window changes width or the columns change —
  // another tab, order, hidden set, font, language, an automatic width given
  // back — and NAME also takes up what the measured columns gain or give as
  // their contents change. It is NOT worked out again when a column is
  // dragged: then the dragged border follows the pointer, the columns to its
  // right move with it, and the table scrolls sideways or leaves room at its
  // right end until the window next changes width.
  const nameFillRef = useRef<number | null>(null)
  const typeBadgeRef = useRef(0)
  const fitWRef = useRef(0)
  const fitSigRef = useRef('')
  const fitColsRef = useRef<Record<string, number>>({})
  const fitHandRef = useRef<Set<string>>(new Set())
  const colResizingRef = useRef(false)
  const [refitTick, setRefitTick] = useState(0)
  const now = useRef(p)
  now.current = p
  const tick = useRef(0)
  tick.current = refitTick

  useLayoutEffect(() => {
    // Whether the table scrolls sideways: over a background picture ACTIONS
    // then covers the columns under it (background.ts), and is otherwise left
    // clear, as the rest of its row. Marked by every pass, and at once when
    // the window changes size — before that frame is drawn, since the pass
    // comes a frame later and a narrower window would show the columns under
    // a clear ACTIONS until it did.
    const markOverflow = (rowW: number, box: number) => {
      document.documentElement.toggleAttribute('data-hx', rowW > box + 0.5)
    }
    const markNow = () => {
      const el = document.querySelector('.tw') as HTMLElement | null
      const rowW = parseFloat(document.documentElement.style.getPropertyValue('--row-w'))
      if (el && Number.isFinite(rowW)) markOverflow(rowW, el.clientWidth)
    }
    let pending = 0
    const schedule = () => {
      if (pending) return
      pending = window.setTimeout(() => {
        pending = 0
        write()
      }, 16)
    }
    const cssNum = (name: string, dflt: number) => {
      const v = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(name))
      return Number.isFinite(v) && v > 0 ? v : dflt
    }
    // The columns on screen, in the tab's order.
    const shownSpec = () =>
      now.current.order
        .map((id) => COLSPEC.find((c) => c.cls === id))
        .filter((c): c is (typeof COLSPEC)[number] => !!c && !now.current.hidden.has(c.cls))
    // A width dragged by hand, in ch; never ACTIONS' (its buttons decide).
    const handW = (cls: string): number => (cls === 'ca' ? 0 : now.current.handCh[cls] || 0)
    // What one "0" is wide in the table's own font. The floors are written in
    // ch so they follow the font-size setting; this is what turns them into the
    // pixels the fit check adds up.
    const chPx = () => {
      let probe = document.getElementById('ch-probe') as HTMLElement | null
      const host = document.querySelector('.tw')
      if (!probe && host) {
        probe = document.createElement('div')
        probe.id = 'ch-probe'
        probe.style.cssText = 'position:absolute;visibility:hidden;pointer-events:none;width:10ch'
        host.appendChild(probe)
      }
      const w = probe ? probe.getBoundingClientRect().width / 10 : 7
      return w > 0 ? w : 7
    }
    const write = () => {
      const el = document.querySelector('.tw') as HTMLElement | null
      if (!el) return
      // What the stylesheet says the flexible columns may shrink to, and how
      // much room the action buttons keep. Both change with the layout.
      for (const c of COLSPEC) {
        if (c.floorVar) c.floor = cssNum(c.floorVar, c.floor)
      }
      // Each chip is one size for every row, and the size is the widest reading
      // it can hold — for speed the ten characters fmtSpeed can produce, for
      // ping four digits, and for both the word shown while the test is still
      // running. Measured in a chip of its own so the sizes follow the
      // font-size setting instead of numbers written here.
      {
        let sp = document.getElementById('sp-probe') as HTMLElement | null
        if (!sp) {
          sp = document.createElement('span')
          sp.id = 'sp-probe'
          sp.className = 'pill'
          sp.style.cssText =
            'position:absolute;visibility:hidden;pointer-events:none;top:0;left:0;' +
            'width:auto;min-width:0;max-width:none;white-space:nowrap'
          el.appendChild(sp)
        }
        const widest = (readings: string[]) => {
          let w = 0
          for (const reading of readings) {
            sp!.textContent = reading
            w = Math.max(w, sp!.getBoundingClientRect().width)
          }
          return Math.ceil(w) + 'px'
        }
        const root = document.documentElement.style
        root.setProperty('--speed-w', widest(['99.99 MB/s', 'connecting…']))
        root.setProperty('--ping-w', widest(['9999ms', 'pinging…', 'timeout']))
        // What TYPE holds at its widest common: a six-letter protocol badge.
        // A longer one (HYSTERIA2, WIREGUARD) ends in an ellipsis.
        sp.className = 'pb'
        typeBadgeRef.current = parseFloat(widest(['TROJAN', 'SS2022', 'ANYTLS']))
        sp.className = 'pill'
      }
      // Every column but NAME and HOST is as wide as the widest thing in it,
      // measured here and written to every row as a pixel count. It cannot be
      // left to max-content: each row is its own grid, so the rows would each
      // answer the question for themselves and stop lining up the moment one of
      // them held a longer word than the rest.
      // What is measured is the ink — the boxes the content actually draws —
      // and never the cell, which is as wide as the column already is and would
      // make each pass record what the pass before it had given away.
      const INK: Record<string, string> = {
        cpr: '.pb',
        ct: '.nb',
        cs: '.sb',
        cp2: '.vc > *',
        cst: '.vc > *',
        csp: '.vc > *',
        ca: '.act-cell > *',
      }
      const ink = (cell: HTMLElement, sel?: string) => {
        let l = Infinity
        let r = -Infinity
        if (sel) {
          const parts = cell.querySelectorAll(sel)
          // A cell holding nothing — no ping taken yet, no history — asks for
          // nothing. Measuring the cell instead is exactly what would feed a
          // column's own width back into itself.
          if (!parts.length) return 0
          parts.forEach((p) => {
            const e2 = p as HTMLElement
            const b = e2.getBoundingClientRect()
            if (!b.width) return
            l = Math.min(l, b.left)
            // What the thing is showing is not always what it has: a badge that
            // is already cut short would otherwise ask for exactly the width
            // that is cutting it, and the ellipsis would never come off. Unless
            // the size was fixed on purpose — the speed chip is one width and
            // an error inside it is meant to end in an ellipsis.
            // A ceiling in pixels, or --fixed, says the stylesheet chose this
            // size on purpose. A ceiling in per cent says only "do not spill
            // out of the cell", which is not a decision about how wide the
            // content is and must not stop the column from growing.
            const cs2 = getComputedStyle(e2)
            const cap = cs2.maxWidth
            const capped =
              (cap !== 'none' && !cap.endsWith('%')) ||
              cs2.getPropertyValue('--fixed').trim() === '1'
            r = Math.max(r, b.right + (capped ? 0 : Math.max(0, e2.scrollWidth - e2.clientWidth)))
          })
        } else {
          const range = document.createRange()
          range.selectNodeContents(cell)
          const b = range.getBoundingClientRect()
          range.detach()
          l = b.left
          r = b.right
        }
        if (!(r > l)) return 0
        const cs = getComputedStyle(cell)
        return Math.ceil(r - l + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight)) + 2
      }
      // The widths are kept while the view is the same, so a column does not
      // change width under a scroll that brings a longer value into the window.
      // They are taken again when the view really changes: another tab, another
      // language, the buttons' labels, the row that is connected.
      // A row that is fully painted — the placeholder rows a tab switch puts up
      // for a moment have a number in them and nothing else. Measuring those
      // and publishing the answer is what made the table blink when a tab was
      // opened: every column briefly took the width of nothing.
      // Only this tab's rows are measured. Right after a switch the table still
      // shows the previous tab's rows for a render, and measuring those gave the
      // new view the old one's widths — a # column six digits wide from a list
      // of 200 000, kept for a tab of twenty. Rows carry their tab (_tab).
      const mine = '.gtable .grow[data-tab="' + CSS.escape(p.tab) + '"]'
      const real = !!document.querySelector(mine + ' .gc.ca')
      const sig = [
        p.tab,
        p.lang,
        getComputedStyle(document.documentElement).getPropertyValue('--app-fs-base'),
        p.connStatus ?? '',
        p.connRaw ?? '',
      ].join('|')
      if (sig !== sigRef.current && real) {
        // The old widths stand until there is something to replace them with:
        // they are the last honest answer, and one view's columns are close
        // enough to the next one's that holding them for a frame is invisible.
        // Each view's widths are kept, so coming back to a tab puts its columns
        // where they were instead of measuring them again in front of the user.
        if (sigRef.current) {
          widthsBySigRef.current.delete(sigRef.current)
          widthsBySigRef.current.set(sigRef.current, wRef.current)
          while (widthsBySigRef.current.size > 24)
            widthsBySigRef.current.delete(widthsBySigRef.current.keys().next().value as string)
        }
        sigRef.current = sig
        wRef.current = { ...(widthsBySigRef.current.get(sig) ?? {}) }
      }
      const want = (cls: string, px: number) => {
        if (px > (wRef.current[cls] ?? 0)) wRef.current[cls] = px
      }
      // A column has to hold its heading as well as its values: TRANSPORT,
      // SECURITY and STABILITY are all longer words than anything under them.
      // A heading is measured along its own flow — each part's width plus its
      // margins — rather than edge to edge. Both matter: the slot kept for the
      // sort arrow is empty, so a range over the text walks straight past it
      // and STABILITY came out nine pixels short; and on the centred columns
      // that same slot is pulled back out with a negative margin so the label
      // sits over its values, which an edge-to-edge reading would charge for
      // twice and push the label off centre again.
      const flowInk = (e: HTMLElement) => {
        // The resize handle on the heading's edge is not part of what it says.
        const kids = Array.from(e.children).filter((k) => !k.classList.contains('col-rz'))
        if (!kids.length) return ink(e)
        let w = 0
        for (const c of kids) {
          const k = c as HTMLElement
          const cs = getComputedStyle(k)
          w += k.getBoundingClientRect().width + parseFloat(cs.marginLeft) + parseFloat(cs.marginRight)
        }
        const cs = getComputedStyle(e)
        return Math.ceil(w + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight)) + 2
      }
      let ciHead = 0
      for (const th of Array.from(document.querySelectorAll('.thw .gh'))) {
        const e = th as HTMLElement
        const cls = e.className.replace('gh ', '').split(' ')[0]
        if (cls === 'ci') ciHead = flowInk(e)
        else want(cls, flowInk(e))
      }
      // The button says connect until it says disconnect, and the difference
      // between the two words is a column that changes width the moment a
      // connection opens — under the pointer that opened it. The room for the
      // longer word is kept from the start, and it is kept by measuring: the
      // word is swapped into a real button, the cell is read, and the word is
      // put back, all before anything is painted. Guessing the difference from
      // a text probe was two pixels out, which is a column that still moves.
      let caWidest = 0
      const caInk = (cell: HTMLElement) => {
        const own = ink(cell, INK.ca)
        if (!caWidest) {
          const lbl = Array.from(cell.querySelectorAll('.lbl-full, .lbl-short')).find(
            (e2) => (e2 as HTMLElement).getBoundingClientRect().width > 0,
          ) as HTMLElement | undefined
          if (!lbl) return own
          const btn = lbl.closest('button')
          if (!btn) return own
          // Both forms of the button, not just both words: the disconnect
          // button is a pixel wider on each side and does not letter-space its
          // label, so the word alone answers a slightly different question.
          const short = lbl.classList.contains('lbl-short')
          const forms = [
            { cls: 'btn sm ghost', word: short ? 'conn' : 'connect' },
            { cls: 'btn sm-disc', word: short ? 'disc' : 'disconnect' },
          ]
          const wore = btn.className
          const said = lbl.textContent
          const seen: number[] = []
          for (const form of forms) {
            btn.className = form.cls
            lbl.textContent = form.word
            seen.push(ink(cell, INK.ca))
          }
          btn.className = wore
          lbl.textContent = said
          // The buttons hang from the right-hand end of the column. With no
          // connection, ACTIONS keeps the same room on its left as every other
          // column; while one is open, the room the longer DISCONNECT takes
          // is added, so the row that wears it fits.
          const live = ['connected', 'connecting', 'disconnecting'].includes(p.connStatus || '')
          const gap = cssNum('--act-gap-min', 10) + (live ? Math.max(0, seen[1] - seen[0]) : 0)
          // On the right the row ends on the line every other control in the
          // window ends on — SETTINGS, TYPE and the mode switch stand on the
          // header's padding. The last thing in the cell — the move grip, or the
          // copy icon where there is none — has no frame, so its own padding is
          // counted as part of that room. It used to keep the same gap as the
          // left, which left the icon well short of that line.
          // Where the table reaches no further than that line, the icon's empty
          // padding is let out past the cell (--cpb-pull) so the glyph still
          // lands on it; the glyph itself never leaves the cell.
          let pad = 0
          let pull = 0
          const hdr = document.querySelector('header') as HTMLElement | null
          const acts = cell.querySelector('.act-cell')
          if (hdr && acts) {
            const line = hdr.getBoundingClientRect().right - (parseFloat(getComputedStyle(hdr).paddingRight) || 0)
            const shown = Array.from(acts.children).filter((k) => (k as HTMLElement).getBoundingClientRect().width > 0)
            const last = shown[shown.length - 1] as HTMLElement | undefined
            const frameless = !!last && (last.classList.contains('cpb') || last.classList.contains('row-grip'))
            const inset = frameless ? parseFloat(getComputedStyle(last!).paddingRight) || 0 : 0
            // The edge of the rows' box, not of the row: a row wider than the
            // window runs on past it, and ACTIONS is held at the box's edge.
            const rowEdge = el.getBoundingClientRect().left + el.clientWidth
            const raw = Math.round(rowEdge - line - inset)
            pad = Math.max(0, raw)
            pull = raw < 0 ? Math.max(raw, -Math.round(inset)) : 0
          }
          document.documentElement.style.setProperty('--act-gap', pad + 'px')
          document.documentElement.style.setProperty('--cpb-pull', pull + 'px')
          // The columns button in the heading row ends where the type filter
          // above it does — the toolbar's padding is not the header's in every
          // layout, so it is the filter itself that is measured.
          {
            const rowEdge = el.getBoundingClientRect().left + el.clientWidth
            const dd = document.querySelector('#toolbar .proto-dd-trigger') as HTMLElement | null
            const line = dd
              ? dd.getBoundingClientRect().right
              : hdr
                ? hdr.getBoundingClientRect().right - (parseFloat(getComputedStyle(hdr).paddingRight) || 0)
                : rowEdge
            document.documentElement.style.setProperty('--colbtn-right', Math.round(rowEdge - line) + 'px')
          }
          document.documentElement.style.setProperty('--act-room', gap + 'px')
          caWidest = Math.max(seen[0], seen[1]) + gap + pad + pull
        }
        return Math.max(own, caWidest)
      }
      if (real) {
        // Only ACTIONS is measured from a row — its buttons, in this language.
        // Every other column is as wide as its heading and a fixed reading
        // (below), the same in every tab: a column sized by what one tab held
        // changed width at every switch, and one long cipher widened SECURITY
        // where it should end in an ellipsis.
        const caCell = document.querySelector(mine + ' .gc.ca') as HTMLElement | null
        // Set, not raised: the measure is the buttons' own, and an earlier,
        // wider answer (the room "disconnect" used to take) must not stay.
        if (caCell) wRef.current['ca'] = caInk(caCell)
        // The # column is as wide as the view's last position from the start,
        // and follows the count both ways. Measured from the rows on screen it
        // grew as a long list was scrolled — six digits past 100 000.
        let probe = document.getElementById('ci-probe') as HTMLElement | null
        if (!probe) {
          probe = document.createElement('div')
          probe.id = 'ci-probe'
          probe.className = 'gc ci'
          probe.style.cssText =
            'position:absolute;visibility:hidden;pointer-events:none;top:0;left:0;display:inline-block;width:auto'
          el.appendChild(probe)
        }
        probe.textContent = '8'.repeat(String(Math.max(1, now.current.total)).length)
        wRef.current['ci'] = Math.max(ciHead, Math.ceil(probe.getBoundingClientRect().width) + 2)
      }
      const shown = shownSpec()
      const ch = chPx()
      // Each column's width: the one dragged by hand, else NAME's and HOST's
      // own, else what the column's contents measured.
      // A cell's own padding, for a column sized by what goes in it.
      const padX = 22
      const chipW = (name: string) => parseFloat(getComputedStyle(document.documentElement).getPropertyValue(name)) || 0
      const fixed: Record<string, number> = {
        cpr: typeBadgeRef.current ? typeBadgeRef.current + padX : 0,
        cp2: chipW('--ping-w') ? chipW('--ping-w') + padX : 0,
        csp: chipW('--speed-w') ? chipW('--speed-w') + padX : 0,
        cip: Math.round(EXIT_CH * ch),
      }
      const pxOf = (cls: string) => {
        const h = handW(cls)
        if (h) return Math.round(h * ch)
        if (cls === 'cn') return Math.round(NAME_CH * ch)
        if (cls === 'ch') return Math.round(HOST_CH * ch)
        const floor = Math.ceil((COLSPEC.find((c) => c.cls === cls)?.floor ?? 10) * ch)
        return Math.max(floor, wRef.current[cls] ?? 0, fixed[cls] ?? 0)
      }
      const box = el.clientWidth
      const widths: Record<string, number> = {}
      for (const c of shown) if (c.cls !== 'cn') widths[c.cls] = pxOf(c.cls)
      const others = Object.values(widths).reduce((a, w) => a + w, 0)
      const hand = new Set(shown.filter((c) => handW(c.cls)).map((c) => c.cls))
      const fitSig = [
        p.tab,
        p.lang,
        getComputedStyle(document.documentElement).getPropertyValue('--app-fs-base'),
        now.current.order.join(','),
        Array.from(now.current.hidden).join(','),
        tick.current,
      ].join('|')
      if (!colResizingRef.current) {
        const gaveBack = Array.from(fitHandRef.current).some((c) => !hand.has(c))
        if (nameFillRef.current === null || gaveBack || Math.abs(box - fitWRef.current) > 1 || fitSig !== fitSigRef.current) {
          nameFillRef.current = box - others
        } else {
          // What the measured columns gained or gave since the last pass comes
          // out of NAME's share; a column dragged by hand is not one of them.
          let delta = 0
          for (const cls of Object.keys(widths)) {
            if (hand.has(cls) || fitHandRef.current.has(cls)) continue
            if (fitColsRef.current[cls] !== undefined) delta += widths[cls] - fitColsRef.current[cls]
          }
          nameFillRef.current -= delta
        }
        fitWRef.current = box
        fitSigRef.current = fitSig
        fitColsRef.current = widths
        fitHandRef.current = hand
      }
      const nameW = Math.max(pxOf('cn'), Math.round(nameFillRef.current ?? 0))
      // ACTIONS is the last track, with the room the other columns leave
      // before it; NAME's share is normally all of that room.
      const tracks = shown.filter((c) => c.cls !== 'ca').map((c) => (c.cls === 'cn' ? nameW : widths[c.cls]) + 'px')
      const caW = shown.some((c) => c.cls === 'ca') ? widths['ca'] : 0
      const cols = tracks.concat(['minmax(0,1fr)', caW + 'px']).join(' ')
      document.documentElement.style.setProperty('--cols', cols)
      document.documentElement.style.setProperty('--cols-head', cols)
      // How wide the row is at least: past the window, the table scrolls.
      const rowW = shown.reduce((a, c) => a + (c.cls === 'cn' ? nameW : widths[c.cls]), 0)
      document.documentElement.style.setProperty('--row-w', rowW + 'px')
      markOverflow(rowW, box)
      // The gutter the vertical scrollbar occupies, mirrored to the heading row
      // so the two grids resolve against the same width. Measured, because it
      // is a system metric — 8px at 100% scaling, more at 125%, zero with
      // overlay scrollbars.
      const gutter = Math.max(0, el.offsetWidth - el.clientWidth)
      document.documentElement.style.setProperty('--sbw', gutter + 'px')
    }

    write()
    // Once more when the first rows have landed: the effect runs as soon as the
    // count is known, and at that moment the window may still hold placeholder
    // rows — which have no buttons to measure.
    const settle = window.setTimeout(() => {
      write()
    }, 300)
    const ro = new ResizeObserver(() => {
      markNow()
      schedule()
    })
    ro.observe(document.documentElement)
    // The table narrows without the window too (the inspector opened beside
    // it): only the mark follows that, the columns are fitted as before.
    const tro = new ResizeObserver(markNow)
    const tw = document.querySelector('.tw')
    if (tw) tro.observe(tw)
    window.addEventListener('resize', schedule)
    // The header and the toolbar ease into the padding of another width class
    // (style.css), and the row's last icon and the columns button line up with
    // them: measured on the way, both stayed several pixels off.
    const settled = (e: TransitionEvent) => {
      if (e.propertyName === 'padding-right' && (e.target as Element).matches('header,#toolbar')) schedule()
    }
    document.addEventListener('transitionend', settled)
    return () => {
      document.removeEventListener('transitionend', settled)
      ro.disconnect()
      tro.disconnect()
      window.removeEventListener('resize', schedule)
      window.clearTimeout(settle)
      if (pending) window.clearTimeout(pending)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [p.total, p.loading, p.tab, p.connStatus, p.connRaw, p.lang, p.fontSize, colSig, refitTick])
  // The connection is in the list because the connected row's button says
  // "disconnect", which is wider than "connect"; the font size because nothing
  // else notices it: the window has not changed size, so no resize arrives, and
  // every width here is measured in the font the setting just changed.

  const refit = useEvent(() => setRefitTick((t) => t + 1))
  // A border is being dragged: the widths follow the pointer and NAME makes up
  // for nothing. NAME dragged itself starts from the width it shows, not from
  // the narrower one of its own under the share.
  const holdName = useEvent((name: boolean) => {
    if (name) nameFillRef.current = 0
    colResizingRef.current = true
  })
  // The widths the drag left are this view's: the next pass takes them as they
  // are rather than as a change NAME should make up for.
  const releaseName = useEvent(() => {
    window.setTimeout(() => {
      colResizingRef.current = false
    }, 50)
  })
  return { refit, holdName, releaseName }
}

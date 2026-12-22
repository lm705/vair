// The window's background picture (core/background.go keeps it).
//
// The picture lies behind everything on a fixed layer of its own (#app-bg),
// made here and not by React: the picture drawn sharp once, the same picture
// blurred once, and the window's colour over both (the dimming). The blurred
// copy shows only where the main window's panels and the table are — it is
// cut to their outlines as they move — so the panels are glass: the picture
// blurred under them, sharp between them. The panels themselves are plain
// colours, as solid as the Panels setting says.
//
// Nothing here repaints the picture while the window works: both copies are
// drawn into canvases the size of the screen and only scaled to the window,
// and a setting moved changes a few rules of a stylesheet of its own
// (#bg-look) rather than a property every element inherits — that cost a
// whole-window restyle per step of a slider. Only the blur draws again, and
// its copy is small.
//
// How solid the panels have to be for the text to read depends on the
// picture, so the part of it on screen is measured: the editor says when the
// panels are less solid than this picture needs (panelsFloor), and the
// panels' secondary text is made as strong as it has to be. The same sample
// gives the picture's tone, which the window's colour takes a touch of, so
// the panels belong to the picture. Buttons and the table's marks have no
// fill of their own and can be given one (Buttons and marks). Dialogs and
// menus keep their solid colours, since they sit over other text.

export type Look = { dim: number; panels: number; blur: number; controls: number }
export const BG_DEFAULTS: Look = { dim: 40, panels: 70, blur: 16, controls: 0 }
export const MAX_BLUR = 40
export const MIN_PANELS = 30

// lookOf is how the picture shows by the settings: the defaults until the
// first picture sets them (bg_panels is 0 until then; 0 is a valid dimming
// and blur, and an empty value is left out of the settings). The buttons'
// fill is 0 unless set, picture or not.
export function lookOf(stg: any): Look {
  const controls = stg?.bg_controls || 0
  if (!stg?.bg_panels) return { ...BG_DEFAULTS, controls }
  return { dim: stg.bg_dim || 0, panels: stg.bg_panels, blur: stg.bg_blur || 0, controls }
}

export const sameLook = (a: Look, b: Look) =>
  a.dim === b.dim && a.panels === b.panels && a.blur === b.blur && a.controls === b.controls

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v))

// ── the layer ────────────────────────────────────────────────────────────────

// The picture as it was handed over, and decoded.
let picUrl = ''
let picSeq = 0
let pic: HTMLImageElement | null = null
// #app-bg and what is in it: the sharp copy, the blurred one (none with no
// blur), and the window's colour over both.
let layer: HTMLDivElement | null = null
let sharp: HTMLCanvasElement | null = null
let glass: HTMLCanvasElement | null = null
let veil: HTMLDivElement | null = null
// The blur the glass was drawn with; -1 before it is.
let drawnBlur = -1
// The outline the glass is cut to, as last written.
let clipped = ''
// The glass again, as a picture a stylesheet can fix to the window: the few
// things that must cover what is under them and still look like the glass —
// ACTIONS while the table scrolls sideways under it, the inspector while it
// lies over the table in a narrow window — draw it as their background.
let fixedUrl = ''
let fixedSeq = 0

// The panels the glass shows under: the main window's, nothing in a dialog.
const PANELS = '#titlebar,header,#toolbar,#sub-bar,.thw,.tw,#dock,.insp-wrap,#conn-bar'

// setBackgroundPicture shows the picture (a validPicture URL), or takes it
// away (''). The layer appears once both copies are drawn, so a new picture
// replaces the old one in one step and never shows half-made.
export async function setBackgroundPicture(url: string) {
  if (url === picUrl) return
  picUrl = url
  const seq = ++picSeq
  if (!url) {
    teardown()
    return
  }
  const img = new Image()
  img.src = url
  try {
    await img.decode()
  } catch {
    if (seq === picSeq) teardown()
    return
  }
  if (seq !== picSeq || !img.naturalWidth) return
  pic = img
  const blur = clamp((lastLook ?? BG_DEFAULTS).blur, 0, MAX_BLUR)
  const s = drawSharp(img)
  const g = drawGlass(img, blur)
  if (!layer) {
    layer = document.createElement('div')
    layer.id = 'app-bg'
    layer.setAttribute('aria-hidden', 'true')
    veil = document.createElement('div')
    veil.className = 'bg-veil'
    layer.append(veil)
    document.body.prepend(layer)
  }
  putSharp(s)
  putGlass(g)
  drawnBlur = blur
  measure()
  // The panels' colours are in place before the panels become glass.
  applyBackgroundLook(lastLook ?? BG_DEFAULTS)
  document.body.classList.add('has-bg')
  track()
  clip()
  makeFixed()
  window.dispatchEvent(new Event('vair-bg-measured'))
}

function teardown() {
  pic = null
  drawnBlur = -1
  clearTimeout(reblur)
  untrack()
  layer?.remove()
  layer = sharp = glass = veil = null
  clipped = ''
  document.body.classList.remove('has-bg')
  fixedSeq++
  if (fixedUrl) URL.revokeObjectURL(fixedUrl)
  fixedUrl = ''
  sample = null
  tone = null
  memo.clear()
  window.dispatchEvent(new Event('vair-bg-measured'))
}

function putSharp(c: HTMLCanvasElement) {
  c.className = 'bg-img'
  if (sharp) sharp.replaceWith(c)
  else layer!.prepend(c)
  sharp = c
}

function putGlass(c: HTMLCanvasElement | null) {
  if (c) {
    c.className = 'bg-glass'
    c.style.clipPath = clipped || 'inset(50%)'
    if (glass) glass.replaceWith(c)
    else veil!.before(c)
  } else glass?.remove()
  glass = c
}

// The screen in CSS pixels: the largest the window can be, so neither copy
// has to be drawn again when the window grows.
const screenSize = (): [number, number] => [
  Math.max(screen.width || 0, innerWidth),
  Math.max(screen.height || 0, innerHeight),
]
// How much a picture iw×ih is scaled to cover a box w×h.
const coverOf = (iw: number, ih: number, w: number, h: number) => Math.max(w / iw, h / ih)

// The sharp copy: as many pixels as the picture covering the screen needs,
// never more than the picture has.
function sharpScale(img: HTMLImageElement) {
  const [w, h] = screenSize()
  const dpr = window.devicePixelRatio || 1
  return Math.min(1, coverOf(img.naturalWidth, img.naturalHeight, w * dpr, h * dpr))
}

function drawSharp(img: HTMLImageElement): HTMLCanvasElement {
  const k = sharpScale(img)
  const c = document.createElement('canvas')
  c.width = Math.max(1, Math.round(img.naturalWidth * k))
  c.height = Math.max(1, Math.round(img.naturalHeight * k))
  const x = c.getContext('2d')
  if (x) {
    x.imageSmoothingQuality = 'high'
    x.drawImage(img, 0, 0, c.width, c.height)
  }
  return c
}

// The blurred copy is small: a blurred picture has no detail to keep, so it is
// drawn at the size where its blur is GLASS_BLUR pixels and scaled up to the
// screen, which blurs it no further. The blur is how it looks with the window
// as large as the screen; a smaller window shows the picture, and its blur,
// smaller.
const GLASS_BLUR = 6

function drawGlass(img: HTMLImageElement, blur: number): HTMLCanvasElement | null {
  if (blur <= 0) return null
  const iw = img.naturalWidth
  const ih = img.naturalHeight
  const [w, h] = screenSize()
  const cover = coverOf(iw, ih, w, h)
  // Canvas pixels per picture pixel, and the blur in canvas pixels.
  const k = Math.min(1, cover * Math.min(1, GLASS_BLUR / blur))
  const r = (blur * k) / cover
  const cw = Math.max(1, Math.round(iw * k))
  const ch = Math.max(1, Math.round(ih * k))
  // Drawn with a margin the picture's own edges are stretched into, so the
  // blur at the edge mixes in the picture and not the empty space round it.
  const m = Math.ceil(r * 3) + 1
  const pad = document.createElement('canvas')
  pad.width = cw + 2 * m
  pad.height = ch + 2 * m
  const p = pad.getContext('2d')
  const c = document.createElement('canvas')
  c.width = cw
  c.height = ch
  const x = c.getContext('2d')
  if (!p || !x) return null
  p.imageSmoothingQuality = 'high'
  p.drawImage(img, 0, 0, pad.width, pad.height)
  p.drawImage(img, m, m, cw, ch)
  if (canFilter(x)) {
    x.filter = 'blur(' + r + 'px)'
    x.drawImage(pad, -m, -m)
    x.filter = 'none'
  } else {
    // No canvas filters (an older WebKit): shrunk so the blur is about a
    // pixel and grown back, the smoothing of the two draws blurs it.
    const f = Math.max(1, r)
    const t = document.createElement('canvas')
    t.width = Math.max(1, Math.round(pad.width / f))
    t.height = Math.max(1, Math.round(pad.height / f))
    const tx = t.getContext('2d')
    if (!tx) return null
    tx.imageSmoothingQuality = 'high'
    tx.drawImage(pad, 0, 0, t.width, t.height)
    x.imageSmoothingQuality = 'high'
    x.drawImage(t, -m, -m, pad.width, pad.height)
  }
  return c
}

function canFilter(x: CanvasRenderingContext2D) {
  if (!('filter' in x)) return false
  x.filter = 'blur(1px)'
  const ok = x.filter === 'blur(1px)'
  x.filter = 'none'
  return ok
}

// makeFixed turns the glass (or the sharp copy, with no blur) into the
// picture the stylesheet fixes to the window, decoded before it is used so
// nothing shows bare while it loads.
function makeFixed() {
  const src = glass || sharp
  if (!src) return
  const seq = ++fixedSeq
  src.toBlob(
    (b) => {
      if (!b || seq !== fixedSeq) return
      const u = URL.createObjectURL(b)
      const im = new Image()
      im.src = u
      im.decode()
        .catch(() => {})
        .then(() => {
          if (seq !== fixedSeq) {
            URL.revokeObjectURL(u)
            return
          }
          const old = fixedUrl
          fixedUrl = u
          if (lastLook) applyBackgroundLook(lastLook)
          if (old) URL.revokeObjectURL(old)
        })
    },
    'image/jpeg',
    0.9,
  )
}

// ── the glass follows the panels ─────────────────────────────────────────────

// The glass is cut to the panels' outlines, measured whenever one of them, or
// the window, changes size, and whenever one comes or goes. A ResizeObserver
// is heard after layout and before the frame is drawn, so the glass is never
// a frame behind the panel it is under.
let ro: ResizeObserver | null = null
let mo: MutationObserver | null = null
let watched: Element[] = []
let settle = 0

function track() {
  if (ro) return
  ro = new ResizeObserver(() => clip())
  mo = new MutationObserver((recs) => {
    for (const r of recs) {
      if (touches(r.addedNodes) || touches(r.removedNodes)) {
        rewatch()
        clip()
        return
      }
    }
  })
  mo.observe(document.body, { childList: true, subtree: true })
  rewatch()
  window.addEventListener('resize', onResize)
  // A window narrower than the page lets the page scroll sideways, and the
  // panels with it (the table's own scrolling moves no panel).
  window.addEventListener('scroll', clip)
}

function untrack() {
  ro?.disconnect()
  mo?.disconnect()
  ro = mo = null
  watched = []
  window.removeEventListener('resize', onResize)
  window.removeEventListener('scroll', clip)
  clearTimeout(settle)
}

function touches(nodes: NodeList) {
  for (const n of Array.from(nodes)) {
    if (n instanceof Element && (n.matches(PANELS) || n.querySelector(PANELS))) return true
  }
  return false
}

function rewatch() {
  if (!ro) return
  const els = Array.from(document.querySelectorAll(PANELS)).filter((e) => !layer?.contains(e))
  if (els.length === watched.length && els.every((e, i) => e === watched[i])) return
  ro.disconnect()
  ro.observe(document.documentElement)
  for (const e of els) ro.observe(e)
  watched = els
}

const px = (v: string) => parseFloat(v) || 0
const n1 = (v: number) => Math.round(v * 10) / 10

// clip cuts the glass to the panels: each one's box with its own rounded
// corners, a pixel wider all round, for the thin edge drawn round a card.
function clip() {
  if (!glass) return
  let d = ''
  for (const e of watched) {
    const b = e.getBoundingClientRect()
    if (b.width < 1 || b.height < 1) continue
    const s = getComputedStyle(e)
    if (s.visibility === 'hidden') continue
    const g = 1
    const x = b.left - g
    const y = b.top - g
    const w = b.width + 2 * g
    const h = b.height + 2 * g
    const lim = Math.min(w, h) / 2
    const rr = (v: string) => {
      const r = px(v)
      return r > 0 ? Math.min(lim, r + g) : 0
    }
    const tl = rr(s.borderTopLeftRadius)
    const tr = rr(s.borderTopRightRadius)
    const br = rr(s.borderBottomRightRadius)
    const bl = rr(s.borderBottomLeftRadius)
    const arc = (r: number, ex: number, ey: number) => (r ? 'A' + n1(r) + ' ' + n1(r) + ' 0 0 1 ' + n1(ex) + ' ' + n1(ey) : 'L' + n1(ex) + ' ' + n1(ey))
    d +=
      'M' + n1(x + tl) + ' ' + n1(y) +
      'H' + n1(x + w - tr) + arc(tr, x + w, y + tr) +
      'V' + n1(y + h - br) + arc(br, x + w - br, y + h) +
      'H' + n1(x + bl) + arc(bl, x, y + h - bl) +
      'V' + n1(y + tl) + arc(tl, x + tl, y) +
      'Z'
  }
  const v = d ? 'path("' + d + '")' : 'inset(50%)'
  if (v === clipped) return
  clipped = v
  glass.style.clipPath = v
}

// After the window's size has settled: the part of the picture on screen is
// measured again, and the copies drawn again if the window has grown past the
// screen they were drawn for (moved to a larger one).
function onResize() {
  clearTimeout(settle)
  settle = window.setTimeout(() => {
    if (!pic || !sharp) return
    if (Math.round(pic.naturalWidth * sharpScale(pic)) > sharp.width * 1.1) {
      putSharp(drawSharp(pic))
      putGlass(drawGlass(pic, drawnBlur))
      makeFixed()
    }
    measure()
    if (lastLook) applyBackgroundLook(lastLook)
    window.dispatchEvent(new Event('vair-bg-measured'))
  }, 200)
}

// ── what the picture is like under the panels ───────────────────────────────

type RGB = [number, number, number]

// The part of the picture on screen, shrunk to a few thousand pixels (RGBA),
// as the panels have it (blurred when the glass is); null with no picture.
let sample: Uint8ClampedArray | null = null
// The picture's tone: its hue, made clear enough to tint with; null for a
// grey picture, which has none to give.
let tone: RGB | null = null
// The look last applied, applied again when the picture is measured again.
let lastLook: Look | null = null

function measure() {
  const src = glass || sharp
  if (!src) return
  const W = Math.max(1, innerWidth)
  const H = Math.max(1, innerHeight)
  const k = coverOf(src.width, src.height, W, H)
  const vw = W / k
  const vh = H / k
  const sw = 64
  const sh = Math.max(1, Math.round((sw * H) / W))
  const m = document.createElement('canvas')
  m.width = sw
  m.height = sh
  const x = m.getContext('2d', { willReadFrequently: true })
  if (!x) return
  x.imageSmoothingQuality = 'high'
  x.drawImage(src, (src.width - vw) / 2, (src.height - vh) / 2, vw, vh, 0, 0, sw, sh)
  sample = x.getImageData(0, 0, sw, sh).data
  tone = toneOf(sample)
  memo.clear()
}

const LIN = Array.from({ length: 256 }, (_, i) => {
  const x = i / 255
  return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4)
})
// WCAG luminance of a colour whose channels may be fractional (a mix).
const lum = (c: RGB) => 0.2126 * LIN[Math.round(c[0])] + 0.7152 * LIN[Math.round(c[1])] + 0.0722 * LIN[Math.round(c[2])]
const ratio = (a: number, b: number) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
// mix lays b over a at t (0–1), as the browser lays a colour with that alpha.
const mix = (a: RGB, b: RGB, t: number): RGB => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]

// A colour as the stylesheet has it (a hex, rgb(), a name) in numbers.
let probe: CanvasRenderingContext2D | null = null
function rgbOfCss(v: string): RGB | null {
  v = v.trim()
  if (!v) return null
  probe = probe || document.createElement('canvas').getContext('2d')
  if (!probe) return null
  probe.fillStyle = '#000'
  probe.fillStyle = v
  const f = String(probe.fillStyle)
  if (f[0] === '#' && f.length === 7) return [parseInt(f.slice(1, 3), 16), parseInt(f.slice(3, 5), 16), parseInt(f.slice(5, 7), 16)]
  const m = f.match(/rgba?\(([^)]+)\)/)
  if (!m) return null
  const p = m[1].split(',').map((x) => parseFloat(x))
  return [p[0], p[1], p[2]]
}
const themeRGB = (name: string): RGB => rgbOfCss(getComputedStyle(document.body).getPropertyValue('--' + name)) || [0, 0, 0]
const hexOf = (c: RGB) => '#' + c.map((v) => Math.round(clamp(v, 0, 255)).toString(16).padStart(2, '0')).join('')
const rgbaOf = (c: RGB, a: number) =>
  'rgba(' + c.map((v) => Math.round(clamp(v, 0, 255))).join(',') + ',' + Math.round(clamp(a, 0, 1) * 1000) / 1000 + ')'

// toneOf is the picture's average hue, at a saturation and lightness a panel
// can be tinted with. A picture with hardly any colour has no tone.
function toneOf(px: Uint8ClampedArray): RGB | null {
  let r = 0, g = 0, b = 0, n = 0
  for (let i = 0; i < px.length; i += 4) {
    r += px[i]
    g += px[i + 1]
    b += px[i + 2]
    n++
  }
  if (!n) return null
  const [h, s] = hsl(r / n / 255, g / n / 255, b / n / 255)
  if (s < 0.08) return null
  return rgbOfHsl(h, clamp(s * 1.4, 0.3, 0.6), 0.5)
}

function hsl(r: number, g: number, b: number): [number, number, number] {
  const max = Math.max(r, g, b), min = Math.min(r, g, b)
  const l = (max + min) / 2
  if (max === min) return [0, 0, l]
  const d = max - min
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
  const h = max === r ? (g - b) / d + (g < b ? 6 : 0) : max === g ? (b - r) / d + 2 : (r - g) / d + 4
  return [h / 6, s, l]
}

function rgbOfHsl(h: number, s: number, l: number): RGB {
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s
  const p = 2 * l - q
  const f = (t: number) => {
    t = t < 0 ? t + 1 : t > 1 ? t - 1 : t
    if (t < 1 / 6) return p + (q - p) * 6 * t
    if (t < 1 / 2) return q
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6
    return p
  }
  return [f(h + 1 / 3) * 255, f(h) * 255, f(h - 1 / 3) * 255]
}

type Colours = { veil: RGB; pane: RGB; text: RGB; dim: RGB; dim2: RGB; sig: string }

// The window's colour and the panels' colour over the picture: the theme's,
// with a touch of the picture's tone (less on the light base, where a tint
// shows sooner); and the text colours the panels are read by.
function colours(): Colours {
  const bg = themeRGB('bg')
  const bg2 = themeRGB('bg2')
  let veil = bg
  let pane = bg2
  if (tone) {
    const k = lum(bg) > 0.5 ? 0.07 : 0.1
    veil = mix(bg, tone, k)
    pane = mix(bg2, tone, k)
  }
  const text = themeRGB('text')
  const dim = themeRGB('dim')
  const dim2 = themeRGB('dim2')
  return { veil, pane, text, dim, dim2, sig: [veil, pane, text, dim].map(hexOf).join() }
}

// How the panels' text is held to reading over the picture. Both colours —
// the main one and the secondary one — should reach what they reach on a
// solid panel: 4.5:1, or the theme's own ratio where that is lower. Measured
// against the picture as it lies under the panels, the dimming included,
// leaving out the 2 % of it that is least favourable (a highlight the size of
// a letter does not make a panel unreadable). The secondary colour may first
// move toward the main one — up to DIM_PULL of the way, so the two still
// differ — as themes made for a picture have it; below that the panels have
// to be more solid, and the editor says so.
const DIM_PULL = 0.6

type Reading = { under: RGB[]; c: Colours; needText: number; needDim: number }

// Worked out once per dimming and kept until the picture, its blur or the
// colours change: a slider moved runs this on every step.
const memo = new Map<string, any>()

function reading(dimPct: number, c: Colours): Reading | null {
  if (!sample) return null
  const key = 'r' + dimPct + c.sig
  const had = memo.get(key)
  if (had) return had
  // Every dimming a slider passed, under every theme tried: kept to a few.
  if (memo.size > 200) memo.clear()
  const d = clamp(dimPct, 0, 90) / 100
  const paneL = lum(c.pane)
  const under: RGB[] = []
  for (let i = 0; i < sample.length; i += 4) under.push(mix([sample[i], sample[i + 1], sample[i + 2]], c.veil, d))
  const r: Reading = {
    under,
    c,
    needText: Math.min(4.5, ratio(lum(c.text), paneL) - 0.05),
    needDim: Math.min(4.5, ratio(lum(c.dim), paneL) - 0.05),
  }
  memo.set(key, r)
  return r
}

// reads: does a colour reach `need` over the picture with the panel `a`
// solid, all but the least favourable 2 % of it.
function reads(r: Reading, col: RGB, need: number, a: number): boolean {
  const l = lum(col)
  const allowed = Math.floor(r.under.length * 0.02)
  let short = 0
  for (const p of r.under) {
    if (ratio(l, lum(mix(p, r.c.pane, a))) < need && ++short > allowed) return false
  }
  return true
}

// panelsFloor is the least solid the panels may be (in %) for the text to
// read over this picture; 0 before the picture is read.
export function panelsFloor(dimPct: number): number {
  const c = colours()
  const r = reading(dimPct, c)
  if (!r) return 0
  const key = 'f' + dimPct + c.sig
  const had = memo.get(key)
  if (had !== undefined) return had
  const f = floorOf(r)
  memo.set(key, f)
  return f
}

function floorOf(r: Reading): number {
  const dimMost = mix(r.c.dim, r.c.text, DIM_PULL)
  const ok = (a: number) => reads(r, r.c.text, r.needText, a) && reads(r, dimMost, r.needDim, a)
  let f = 0
  if (!ok(0)) {
    let lo = 0, hi = 100
    while (hi - lo > 1) {
      const m = (lo + hi) >> 1
      if (ok(m / 100)) hi = m
      else lo = m
    }
    f = hi
  }
  return f
}

// dimOver is the secondary colour over the picture with the panels `a` solid:
// the theme's own where it reads, else moved toward the main colour just as
// far as it has to — and no further than DIM_PULL.
function dimOver(r: Reading, a: number): RGB {
  for (let t = 0; t < DIM_PULL; t += 0.05) {
    const c = mix(r.c.dim, r.c.text, t)
    if (reads(r, c, r.needDim, a)) return c
  }
  return mix(r.c.dim, r.c.text, DIM_PULL)
}

// ── how it shows ─────────────────────────────────────────────────────────────

// The rules the look writes, in a stylesheet of its own; their selectors stay,
// their declarations change. Each touches only the elements it names.
const RULES: { sel: string; media?: string }[] = [
  // 0 The panels' own colour.
  { sel: 'body.has-bg :is(#titlebar,header,#toolbar,#sub-bar,.thw,.tw,#dock,.insp-wrap,#conn-bar)' },
  // 1–5 The connection bar's states, as solid as the panels.
  { sel: 'body.has-bg #conn-bar.cp' },
  { sel: 'body.has-bg #conn-bar.conn-tun' },
  { sel: 'body.has-bg #conn-bar.conn-dpi' },
  { sel: 'body.has-bg #conn-bar.cc' },
  { sel: 'body.has-bg #conn-bar.ce' },
  // 6–9 The rows' tints, in the order the base rules give them; --rowtint is
  // the same tint for ACTIONS while it has a background of its own.
  { sel: 'body.has-bg .grow:hover' },
  { sel: 'body.has-bg .grow.selected' },
  { sel: 'body.has-bg .grow.row-cp' },
  { sel: 'body.has-bg .grow.row-ct' },
  // 10 The secondary text in the main window, as strong as it has to be, and
  // the faint marks with it; dialogs keep the theme's own.
  { sel: 'body.has-bg :is(#titlebar,header,.main-row,#conn-bar)' },
  // 11 The buttons' and marks' fill (style.css lays it under them). Set on
  // the panels and inherited: changed there it costs half what it costs set
  // on the five hundred buttons and marks themselves.
  { sel: 'body.has-bg :is(#titlebar,header,.main-row,#conn-bar,#dock)' },
  // 12–13 ACTIONS while the table is wider than the window (app/columnfit.ts sets
  // data-hx): the columns scroll under it, so it covers them with the glass
  // fixed to the window, which looks like the rest of the row.
  { sel: 'html[data-hx] body.has-bg .grow > .gc.ca' },
  { sel: 'html[data-hx] body.has-bg .ghead > .gh.ca,html[data-hx] body.has-bg .ghead > .gh.ca::after' },
  // 14 The inspector lying over the table in a narrow window covers it too.
  // #root, to outrank rule 0, whose :is() counts as an id.
  { sel: 'body.has-bg #root .insp-wrap', media: '(max-width:980px)' },
]

let sheet: CSSStyleSheet | null = null
const written: string[] = []

// A null leaves the rule as it is.
function write(decls: (string | null)[]) {
  if (!sheet) {
    const el = document.createElement('style')
    el.id = 'bg-look'
    document.head.appendChild(el)
    sheet = el.sheet
    if (!sheet) return
    RULES.forEach((r, i) => sheet!.insertRule(r.media ? '@media ' + r.media + '{' + r.sel + '{}}' : r.sel + '{}', i))
  }
  decls.forEach((d, i) => {
    if (d === null || written[i] === d) return
    written[i] = d
    let rule = sheet!.cssRules[i]
    if (rule instanceof CSSMediaRule) rule = rule.cssRules[0]
    ;(rule as CSSStyleRule).style.cssText = d
  })
}

// applyBackgroundLook sets how the picture shows: how much of the window's
// colour lies over it, how solid the panels and the buttons are, their
// secondary text as strong as it needs, how blurred the glass is, and the
// colours with the picture's tone. Only what changed is written; with no
// picture it is kept for when one comes.
//
// `live` is a slider being moved: the secondary text is then left as it is
// until the slider rests (the settings come back and this runs again) —
// recolouring every word in the window takes longer than a frame.
export function applyBackgroundLook(look: Look, live = false) {
  lastLook = look
  if (!layer || !pic) return
  const dim = clamp(look.dim, 0, 90)
  const panels = clamp(look.panels, MIN_PANELS, 100)
  const blur = clamp(look.blur, 0, MAX_BLUR)
  const ctl = clamp(look.controls, 0, 100)
  if (blur !== drawnBlur) {
    putGlass(drawGlass(pic, blur))
    drawnBlur = blur
    clip()
    // Measured and turned into the fixed picture once the slider rests.
    clearTimeout(reblur)
    reblur = window.setTimeout(() => {
      measure()
      makeFixed()
      if (lastLook) applyBackgroundLook(lastLook)
      window.dispatchEvent(new Event('vair-bg-measured'))
    }, 250)
  }
  const c = colours()
  const r = reading(dim, c)
  const a = panels / 100
  let textRule: string | null = null
  if (!live) {
    const dimGlass = r ? dimOver(r, a) : c.dim
    const dim2Glass = r ? mix(c.dim2, dimGlass, 0.35) : c.dim2
    textRule = '--dim:' + hexOf(dimGlass) + ';--dim2:' + hexOf(dim2Glass)
  }
  if (veil) {
    const vb = hexOf(c.veil)
    const vo = String(dim / 100)
    if (veil.dataset.c !== vb) veil.style.backgroundColor = veil.dataset.c = vb
    if (veil.style.opacity !== vo) veil.style.opacity = vo
  }
  const pane = rgbaOf(c.pane, a)
  const veilL = rgbaOf(c.veil, dim / 100)
  const P = panels + '%'
  const tint = (v: string) => 'color-mix(in srgb,var(' + v + ') ' + P + ',transparent)'
  const flat = (v: string) => 'linear-gradient(' + v + ',' + v + ')'
  const fixed = (fixedUrl ? 'url("' + fixedUrl + '") center/cover no-repeat fixed,' : '') + 'var(--bg)'
  const glassBg = flat(pane) + ',' + flat(veilL) + ',' + fixed
  write([
    'background:' + pane,
    'background:' + tint('--cbar-cp'),
    'background:' + tint('--cbar-tun'),
    'background:' + tint('--cbar-dpi'),
    'background:' + tint('--cbar-cc'),
    'background:' + tint('--cbar-ce'),
    'background:' + tint('--bg3') + ';--rowtint:' + tint('--bg3'),
    '--rowtint:color-mix(in srgb,var(--accent) 8%,transparent)',
    'background:' + tint('--row-cp') + '!important;--rowtint:' + tint('--row-cp'),
    'background:' + tint('--row-ct') + '!important;--rowtint:' + tint('--row-ct'),
    textRule,
    '--ctl-fill:' + rgbaOf(c.pane, ctl / 100),
    'background:linear-gradient(var(--rowtint),var(--rowtint)),' + glassBg,
    'background:' + glassBg,
    'background:' + glassBg,
  ])
}
let reblur = 0

// ── the picture file ─────────────────────────────────────────────────────────

// A picture as the program hands it over: a JPEG data URL and nothing else,
// since it goes into an image's source.
const PICTURE = /^data:image\/jpeg;base64,[A-Za-z0-9+/]+=*$/
export const validPicture = (u: string) => PICTURE.test(u || '')

// The longest side the kept copy may have: sharp on a 1440p screen, and a
// few hundred kilobytes as a JPEG.
const MAX_SIDE = 2560
// Larger files are refused before they are read: a picture is never this big,
// and reading one would hold the window for a while.
const MAX_FILE = 60 * 1024 * 1024

export class PictureError extends Error {}

// shrinkPicture reads a picture the user picked and gives it back as a JPEG
// data URL no larger than MAX_SIDE on its long side. Drawing it again leaves
// out everything the file carried besides its pixels — the place a photo was
// taken, the camera, the date — and turns it the way it was shot.
export async function shrinkPicture(file: File): Promise<string> {
  if (file.type && !file.type.startsWith('image/')) throw new PictureError('This file is not a picture.')
  if (file.size > MAX_FILE) throw new PictureError('The picture is too large: up to 60 MB.')
  let bitmap: ImageBitmap | null = null
  let img: HTMLImageElement | null = null
  let url = ''
  try {
    try {
      bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' })
    } catch {
      url = URL.createObjectURL(file)
      img = new Image()
      img.src = url
      await img.decode()
    }
    const w = bitmap ? bitmap.width : img!.naturalWidth
    const h = bitmap ? bitmap.height : img!.naturalHeight
    if (!w || !h) throw new PictureError('This file could not be read as a picture.')
    const k = Math.min(1, MAX_SIDE / Math.max(w, h))
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(w * k))
    canvas.height = Math.max(1, Math.round(h * k))
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new PictureError('This file could not be read as a picture.')
    // A transparent picture lands on black: a JPEG has no transparency.
    ctx.fillStyle = '#000'
    ctx.fillRect(0, 0, canvas.width, canvas.height)
    ctx.imageSmoothingQuality = 'high'
    ctx.drawImage((bitmap || img)!, 0, 0, canvas.width, canvas.height)
    return canvas.toDataURL('image/jpeg', 0.86)
  } catch (e) {
    if (e instanceof PictureError) throw e
    throw new PictureError('This file could not be read as a picture.')
  } finally {
    bitmap?.close()
    if (url) URL.revokeObjectURL(url)
  }
}

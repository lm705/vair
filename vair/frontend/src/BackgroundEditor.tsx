// BackgroundEditor is Settings → Appearance → Background picture: choose a
// picture, take it away, and how it shows — the dimming over it, how solid
// the panels are, the blur under them — and put those back as they were at
// first. A slider shows its change on the next frame and is written a moment
// after the hand stops. A new or removed picture reaches every window through
// the settings broadcast. Where the panels are less solid than this picture
// needs for the text to read, it says so; the panels stay as set.
import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { SettingsService } from '../bindings/vair/internal/services'
import { BG_DEFAULTS, MAX_BLUR, MIN_PANELS, PictureError, applyBackgroundLook, lookOf, panelsFloor, sameLook, shrinkPicture, type Look } from './background'


export default function BackgroundEditor({
  stg,
  apply,
  tt,
  hint,
  opt,
}: {
  stg: any
  apply: (patch: Record<string, any>) => void
  tt: (en: string) => string
  hint: (en: string, opts?: any[]) => ReactNode
  opt: (name: string, desc: string, def?: boolean) => any
}) {
  const has = !!stg?.bg_image
  const saved = lookOf(stg)
  const [draft, setDraft] = useState<Look | null>(null)
  const look = draft ?? saved
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const file = useRef<HTMLInputElement>(null)
  // The floor moves when the window measures the picture (a new picture, a
  // new blur, another size of window).
  const [, remeasured] = useState(0)
  useEffect(() => {
    const on = () => remeasured((n) => n + 1)
    window.addEventListener('vair-bg-measured', on)
    return () => window.removeEventListener('vair-bg-measured', on)
  }, [])
  const floor = has ? panelsFloor(look.dim) : 0

  // A write waits while a slider is dragged; the latest of what it needs is
  // read when it runs.
  const live = useRef({ apply })
  live.current = { apply }
  const pending = useRef<Look | null>(null)
  const timer = useRef(0)
  const flush = () => {
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = 0
    const next = pending.current
    pending.current = null
    if (!next) return
    live.current.apply({ bg_dim: next.dim, bg_panels: next.panels, bg_blur: next.blur, bg_controls: next.controls })
    setDraft(null)
  }
  // The window shows a slider's change once a frame, however many steps the
  // hand made in it.
  const frame = useRef(0)
  useEffect(
    () => () => {
      cancelAnimationFrame(frame.current)
      flush()
    },
    [],
  )
  const set = (patch: Partial<Look>) => {
    const next = { ...look, ...patch }
    pending.current = next
    setDraft(next)
    if (!frame.current)
      frame.current = requestAnimationFrame(() => {
        frame.current = 0
        if (pending.current) applyBackgroundLook(pending.current, true)
      })
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(flush, 300)
  }
  const reset = () => {
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = 0
    pending.current = null
    setDraft(null)
    applyBackgroundLook(BG_DEFAULTS)
    live.current.apply({ bg_dim: BG_DEFAULTS.dim, bg_panels: BG_DEFAULTS.panels, bg_blur: BG_DEFAULTS.blur, bg_controls: BG_DEFAULTS.controls })
  }

  const pick = async (f: File | undefined) => {
    if (!f) return
    setErr('')
    setBusy(true)
    try {
      const url = await shrinkPicture(f)
      await SettingsService.SetBackgroundImage(url)
    } catch (e: any) {
      setErr(e instanceof PictureError ? tt(e.message) : tt('The picture could not be set.'))
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }
  const remove = async () => {
    setErr('')
    await SettingsService.ClearBackgroundImage()
  }

  const slider = (key: keyof Look, label: string, min: number, max: number, unit: string) => (
    <div className="modal-row bg-slider">
      <span className="modal-row-label">{tt(label)}</span>
      <input
        type="range"
        className="te-range"
        min={min}
        max={max}
        step={1}
        value={look[key]}
        aria-label={tt(label)}
        onChange={(e) => set({ [key]: Number(e.target.value) })}
      />
      <span className="bg-val">{look[key] + unit}</span>
    </div>
  )

  return (
    <div className="bg-editor">
      <div className="modal-row">
        <span className="modal-row-label">{tt('Picture')}</span>
        <span className="bg-btns">
          <input ref={file} type="file" accept="image/*" hidden onChange={(e) => pick(e.target.files?.[0])} />
          <button type="button" className="btn ghost" disabled={busy} onClick={() => file.current?.click()}>
            {busy ? tt('reading…') : has ? tt('Change…') : tt('Choose…')}
          </button>
          {has && (
            <button type="button" className="btn ghost" disabled={busy} onClick={remove}>
              {tt('Remove')}
            </button>
          )}
        </span>
      </div>
      {err && <div className="bg-err">{err}</div>}
      {has && (
        <>
          {slider('dim', 'Dimming', 0, 90, '%')}
          {hint('How much of the window colour lies over the picture: more keeps the text easier to read.', [opt('40%', '', true)])}
          {slider('panels', 'Panels', MIN_PANELS, 100, '%')}
          {floor > look.panels && (
            <div className="bg-note">{tt('For the text to read over this picture, the panels need at least {n}%.').replace('{n}', String(floor))}</div>
          )}
          {hint('How solid the panels and the table are over the picture: at 100% they hide it.', [opt('70%', '', true)])}
          {slider('controls', 'Buttons and marks', 0, 100, '%')}
          {hint('How solid the buttons and the table marks — type, transport, security, ping, speed — are over the picture: at 0% they let it show through, at 100% they have the panel colour under them.', [opt('0%', '', true)])}
          {slider('blur', 'Blur', 0, MAX_BLUR, ' px')}
          {hint('How blurred the picture is under the panels and the table. The picture itself stays sharp.', [opt('16 px', '', true)])}
          <div className="te-actions">
            <button type="button" className="btn ghost" onClick={reset} disabled={sameLook(look, BG_DEFAULTS)}>
              {tt('reset the picture settings')}
            </button>
          </div>
        </>
      )}
    </div>
  )
}

import { useCallback, useEffect, useRef, useState } from 'react'
import { SettingsService } from '../../bindings/vair/internal/services'
import { applyBackgroundLook, lookOf, setBackgroundPicture, validPicture } from '../background'
import { t10 } from '../i18n'
import { followPort } from '../remote'
import { applyAppearance, setFontVar } from '../theme'
import { STANDALONE_AUTO, type TT } from './types'
import { useEvent, useWailsEvent } from './useEvent'

const applyTheme = (th?: string) => document.body.classList.toggle('theme-light', th === 'light')

const applyFonts = (s: any) => {
  setFontVar('--modal-fs-base', s?.modal_font_size || 12)
  setFontVar('--app-fs-base', s?.app_font_size || 13)
}

// The settings as this window holds them, the language, and everything of the
// page they decide: theme, colours, fonts, background, hints. A change applies
// at once — there is no Save button. onApplied hears what the program made of
// a change.
export function useSettings(onApplied: (s: any) => void) {
  const [stg, setStg] = useState<any>(null)
  const [lang, setLang] = useState('en') // until the settings say
  // "Show setting descriptions" as the dialogs see it. The body class below
  // still drives the stylesheet; this drives the marks that replace the
  // paragraphs, which are React's to draw.
  const [hideHints, setHideHints] = useState(false)

  // The user's colours for the base on screen (theme.ts), and the logo, after
  // every change of the settings — this window's, another window's, the tray's
  // reset.
  useEffect(() => {
    const base = stg?.theme === 'light' ? 'light' : 'dark'
    applyAppearance(base, stg?.appearance?.[base])
  }, [stg?.theme, stg?.appearance])
  useEffect(() => {
    document.body.classList.toggle('no-logo', !!stg?.hide_logo)
  }, [stg?.hide_logo])
  const loaded = !!stg
  useEffect(() => {
    if (loaded) followPort(stg.remote_port)
  }, [loaded, stg?.remote_port])
  // The background picture (background.ts): fetched when the settings say
  // another one is there, and how it shows after every change.
  const [bgUrl, setBgUrl] = useState('')
  useEffect(() => {
    if (!stg?.bg_image) {
      setBgUrl('')
      return
    }
    let gone = false
    SettingsService.BackgroundImage()
      .then((u: string) => {
        if (!gone) setBgUrl(validPicture(u) ? u : '')
      })
      .catch(() => {})
    return () => {
      gone = true
    }
  }, [stg?.bg_image])
  // background.ts draws it on a layer of its own, outside React, and shows it
  // as the settings say — again when the theme or its colours change, since
  // the panels' colours and the text over them are worked out from them.
  useEffect(() => {
    setBackgroundPicture(bgUrl)
  }, [bgUrl])
  useEffect(() => {
    applyBackgroundLook(lookOf(stg))
  }, [stg?.bg_dim, stg?.bg_panels, stg?.bg_blur, stg?.bg_controls, stg?.theme, stg?.appearance])

  // One class on <body> rather than a prop threaded through four dialogs: every
  // hint is already a .modal-hint, so hiding them is a stylesheet's job and the
  // setting reaches the tab, settings and auto dialogs — including the
  // standalone auto window — without any of them knowing about it. The state
  // beside it is for the descriptions that can be opened again: those are drawn
  // by <Hint>, and a stylesheet cannot put a button where a paragraph was.
  const applyHints = (hide?: boolean) => {
    setHideHints(!!hide)
    document.body.classList.toggle('no-hints', !!hide)
  }

  // The settings with every change made in this window, the ones still on their
  // way to the program included: the next change is made to these. Made to the
  // ones last drawn, the second of two quick changes put the first one back.
  const now = useRef<any>(null)
  const keep = (s: any) => {
    now.current = s
    setStg(s)
  }
  const show = (s: any) => {
    keep(s)
    setLang(s?.language || 'en')
    applyTheme(s?.theme)
    applyHints(s?.hide_hints)
    applyFonts(s)
  }

  // Changes go one after another, and what is changed while one is on its way
  // goes with the next: two at once could be stored in either order. What the
  // program tells every window of a change (settings_update) meanwhile would
  // take the ones on their way back; it is asked for again afterwards.
  const waiting = useRef<Record<string, any>>({})
  const sending = useRef(false)
  const missed = useRef(false)
  const send = async (patch: Record<string, any>) => {
    Object.assign(waiting.current, patch)
    if (sending.current) return
    sending.current = true
    let applied: any
    while (Object.keys(waiting.current).length > 0) {
      const next = waiting.current
      waiting.current = {}
      // An undefined would be left out of the message; a null sets the default.
      for (const k in next) next[k] ??= null
      try {
        applied = await SettingsService.Change(next)
        keep({ ...applied, ...waiting.current })
      } catch {
        missed.current = true // not stored: show what is
      }
    }
    sending.current = false
    if (applied) onApplied(applied)
    if (missed.current) load()
    missed.current = false
  }

  const load = useEvent(() =>
    SettingsService.Get().then((s: any) => {
      if (STANDALONE_AUTO) document.body.classList.add('auto-standalone')
      if (!sending.current) show(s)
      return s
    }),
  )
  const refresh = useEvent(() =>
    SettingsService.Get().then((s: any) => {
      if (!sending.current) keep(s)
    }),
  )
  const apply = useEvent((patch: Record<string, any>) => {
    if (!now.current) return
    keep({ ...now.current, ...patch })
    if ('theme' in patch) applyTheme(patch.theme)
    if ('language' in patch) setLang(patch.language || 'en')
    if ('modal_font_size' in patch)
      setFontVar('--modal-fs-base', patch.modal_font_size || 12)
    if ('app_font_size' in patch) setFontVar('--app-fs-base', patch.app_font_size || 13)
    if ('hide_hints' in patch) applyHints(patch.hide_hints)
    send(patch)
  })
  // hold keeps a field that was written through a setter of its own.
  const hold = useEvent((patch: Record<string, any>) => {
    if (now.current) keep({ ...now.current, ...patch })
  })

  // Settings changed — possibly in ANOTHER window. The detached AUTO panel
  // is a second copy of this frontend and used to read the settings once,
  // at startup, so switching the language in the main window left it in the
  // old one. Presentation only: the language, theme, hint density and font
  // size, plus the settings object the dialogs read.
  useWailsEvent('settings_update', (e: any) => {
    const s = e?.data?.payload
    if (!s) return
    if (sending.current) missed.current = true
    else show(s)
  })

  const tt: TT = useCallback((en: string) => t10(lang, en), [lang])
  return { stg, lang, tt, hideHints, load, refresh, apply, hold }
}

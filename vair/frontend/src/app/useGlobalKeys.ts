import { useEffect } from 'react'
import { dialogOpen } from '../dialogkeys'
import { pasteworthy } from '../paste'
import { useEvent } from './useEvent'

const inField = (el: Element | null) => !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')

// The keys and the clipboard for the window as a whole: Ctrl+A selects every
// row in view, Delete or Backspace deletes the selected ones, Esc closes a menu
// or clears the selection, Ctrl+V adds what is in the clipboard to the tab, and
// Ctrl+C copies the selected configurations.
export function useGlobalKeys(on: {
  selectAll: () => void
  del: () => boolean // deletes the selected rows; false when there is nothing to delete here
  escape: () => void
  paste: (text: string) => void
  copyRows: () => string | null // what to put on the clipboard; null with no rows selected
}) {
  const onKey = useEvent((e: KeyboardEvent) => {
    // A dialog over the table has the keyboard: Delete pressed on one of its
    // buttons is not a request to delete the rows behind it, and Esc closes
    // the dialog rather than the selection under it (dialogkeys.ts).
    if (dialogOpen()) return
    const field = inField(document.activeElement)
    // e.code is layout-independent — Ctrl+A must work on a RU keyboard too
    // (there e.key is 'ф').
    if (e.ctrlKey && e.code === 'KeyA') {
      if (field) return
      e.preventDefault()
      on.selectAll()
    } else if ((e.key === 'Delete' || e.key === 'Backspace') && !field) {
      if (on.del()) e.preventDefault()
    } else if (e.key === 'Escape') {
      // A description popup or an open list closes with this key; the
      // selection behind it stays.
      if (!document.querySelector('.hint-pop,.vsel-list')) on.escape()
    }
  })
  const onPaste = useEvent((e: ClipboardEvent) => {
    if (inField(document.activeElement)) return
    const text = e.clipboardData?.getData('text') || ''
    if (text) {
      if (pasteworthy(text)) on.paste(text)
      return
    }
    // Some webviews hand an empty clipboardData on the synthetic event —
    // fall back to the async clipboard API.
    navigator.clipboard
      ?.readText?.()
      .then((t) => {
        if (pasteworthy(t)) on.paste(t)
      })
      .catch(() => {})
  })
  // The 'copy' event is the reliable path in a webview: the async clipboard API
  // is often blocked.
  const onCopy = useEvent((e: ClipboardEvent) => {
    if (inField(document.activeElement)) return
    // Someone who has highlighted text — in the log panel, in a hint, anywhere
    // — is copying that text. Rows can stay selected for a long time, and this
    // handler used to overwrite the clipboard with them, which made copying a
    // log line by hand impossible.
    const textSel = window.getSelection()
    if (textSel && !textSel.isCollapsed && String(textSel).trim() !== '') return
    const text = on.copyRows()
    if (!text) return
    e.preventDefault()
    e.clipboardData?.setData('text/plain', text)
  })
  // The native (browser) context menu is off everywhere except inputs: the app
  // draws its own for rows, tabs and the empty area.
  const onMenu = useEvent((e: MouseEvent) => {
    if (!inField(e.target as Element | null)) e.preventDefault()
  })
  useEffect(() => {
    document.addEventListener('keydown', onKey, true)
    document.addEventListener('paste', onPaste)
    document.addEventListener('copy', onCopy)
    document.addEventListener('contextmenu', onMenu)
    return () => {
      document.removeEventListener('keydown', onKey, true)
      document.removeEventListener('paste', onPaste)
      document.removeEventListener('copy', onCopy)
      document.removeEventListener('contextmenu', onMenu)
    }
  }, [onKey, onPaste, onCopy, onMenu])
}

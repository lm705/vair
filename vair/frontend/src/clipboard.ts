// Copying to the OS clipboard, from anywhere in the app.
//
// The async navigator.clipboard API is often blocked in the embedded webview
// (the page is served from a custom scheme, which is not a secure context), so
// every copy falls back to a hidden textarea and execCommand. Kept here rather
// than in App so the dialogs can copy without importing the whole application.
//
// Resolves to whether the text was copied.
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fall through */
  }
  return execCopy(text)
}

function execCopy(text: string): boolean {
  // Selecting the text takes the focus; the button that asked gets it back.
  const had = document.activeElement as HTMLElement | null
  const ta = document.createElement('textarea')
  ta.value = text
  ta.style.position = 'fixed'
  ta.style.top = '-1000px'
  ta.style.opacity = '0'
  document.body.appendChild(ta)
  ta.select()
  let done = false
  try {
    done = document.execCommand('copy')
  } catch {
    /* ignore */
  }
  document.body.removeChild(ta)
  had?.focus?.({ preventScroll: true })
  return done
}

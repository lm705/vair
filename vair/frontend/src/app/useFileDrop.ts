import { useEffect } from 'react'

// Files dropped onto the window.
export function useFileDrop(activeTab: string) {
  // File drop is a USER-TAB feature (a dropped file becomes one of that tab's
  // sources), and SOURCES is the built-in read-only list — so the drop target is
  // attached only while a user tab is active. Without the attribute Wails raises
  // no event and shows no highlight, which is exactly the "not allowed here"
  // behaviour we want on SOURCES.
  useEffect(() => {
    const root = document.getElementById('root')
    if (!root) return
    if (activeTab && activeTab !== 'main') root.setAttribute('data-file-drop-target', '')
    else root.removeAttribute('data-file-drop-target')
  }, [activeTab])
  // The drop highlight is the Wails runtime's: it adds a class while a file is
  // over the window and is meant to take it off when the file leaves. It never
  // does on Windows. Its dragleave handler skips every event whose relatedTarget
  // is null — a workaround for WebKitGTK and macOS, which send such events in
  // the middle of a drag — and a drag leaving the WINDOW is exactly that event
  // in WebView2. So the frame stayed on screen after the file was taken away.
  //
  // Taken off here, twice over. A leave with nothing to enter and the pointer
  // outside the viewport is a drag that has left: cleared at once. And while a
  // drag is over the page the browser repeats dragover at least every 350 ms
  // (the HTML spec asks for it even when the pointer is still), so a second
  // without one means the drag is gone however it ended — dropped elsewhere,
  // cancelled with Esc, or a leave this code never saw.
  useEffect(() => {
    const clear = () => {
      document
        .querySelectorAll('.file-drop-target-active')
        .forEach((e) => e.classList.remove('file-drop-target-active'))
    }
    let quiet = 0
    const alive = () => {
      window.clearTimeout(quiet)
      quiet = window.setTimeout(clear, 1000)
    }
    const leave = (e: DragEvent) => {
      if (e.relatedTarget !== null) return
      const outside =
        e.clientX <= 0 || e.clientY <= 0 || e.clientX >= window.innerWidth || e.clientY >= window.innerHeight
      if (outside) {
        window.clearTimeout(quiet)
        clear()
      }
    }
    const done = () => {
      window.clearTimeout(quiet)
      clear()
    }
    document.addEventListener('dragenter', alive, true)
    document.addEventListener('dragover', alive, true)
    document.addEventListener('dragleave', leave, true)
    document.addEventListener('drop', done, true)
    document.addEventListener('dragend', done, true)
    return () => {
      window.clearTimeout(quiet)
      document.removeEventListener('dragenter', alive, true)
      document.removeEventListener('dragover', alive, true)
      document.removeEventListener('dragleave', leave, true)
      document.removeEventListener('drop', done, true)
      document.removeEventListener('dragend', done, true)
    }
  }, [])
}

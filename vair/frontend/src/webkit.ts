// WebKitGTK — the WebView of the Linux build — segfaults in native code when a
// View Transition is composited (seen on Ubuntu 24.04, WebKitGTK 2.52.6, opening
// a config tab: the crossfade runs startViewTransition and the renderer crashes).
// The API is present there, so the feature test alone let it through; the tab
// crossfade is turned off here so it is never called. Its user agent is the
// WebKitGTK shape — AppleWebKit on Linux, with no Chromium — which the web UI
// (opened in a real browser) does not match, so the crossfade still runs there.
export const isWebKitGTK =
  typeof navigator !== 'undefined' &&
  /\bAppleWebKit\b/.test(navigator.userAgent) &&
  /\bLinux\b/.test(navigator.userAgent) &&
  !/\bChrom(e|ium)\b/.test(navigator.userAgent)

// callError is the text of a failed binding call, as the backend wrote it.
//
// The runtime rejects with an Error whose message is the whole answer the call
// came back with — {"message":"…","cause":{},"kind":"RuntimeError"} — so the
// window showed that JSON, and the translation, keyed by the backend's
// sentence, never matched it. An error that is not such an answer (a network
// failure, a plain string) is returned as it is.
export function callError(e: any): string {
  const raw = String(e?.message ?? e ?? '')
  if (raw.startsWith('{')) {
    try {
      const j = JSON.parse(raw)
      if (j && typeof j.message === 'string' && j.message) return j.message
    } catch {
      // not JSON after all: the text itself
    }
  }
  return raw
}

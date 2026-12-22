import { useState } from 'react'
import { ConnService } from '../bindings/vair/internal/services'

// The red chip that stands in for a disconnect when there is nothing to
// disconnect from.
//
// It says "releasing" while it works, and that is not decoration: opening the
// firewall is a PowerShell run of a second or more, and with the chip sitting
// there unchanged the first click read as a click that did nothing. The second
// one then arrived while the first was still working.
export default function BlockedChip({ tt }: { tt: (s: string) => string }) {
  const [busy, setBusy] = useState(false)
  return (
    <button
      className="pchip blocked-chip"
      disabled={busy}
      title={tt('Traffic is blocked by the kill-switch. Click to release it.')}
      onClick={() => {
        setBusy(true)
        Promise.resolve(ConnService.ReleaseBlock()).finally(() => setBusy(false))
      }}
    >
      {busy ? tt('releasing…') : tt('traffic blocked ✕')}
    </button>
  )
}

import { useState } from 'react'
import { REMOTE_LOST, type Lost } from '../remote'
import type { TT } from './types'
import { useWailsEvent } from './useEvent'

// The web page's notice that it has lost the program: until it is back, what
// the page shows is what was true before.
export default function RemoteLost({ tt }: { tt: TT }) {
  const [lost, setLost] = useState<Lost>('')
  useWailsEvent(REMOTE_LOST, (e: any) => setLost(e?.data || ''))
  if (!lost) return null
  return (
    <div className="upd-banner remote-lost" role="status">
      {lost === 'key'
        ? tt('This page no longer has access: the key was changed. Open the new link from the settings of Vair.')
        : tt('No connection to Vair on the computer. What this page shows may be out of date.')}
    </div>
  )
}

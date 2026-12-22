import { useState } from 'react'
import { AutoService } from '../../bindings/vair/internal/services'
import { useEvent, useWailsEvent } from './useEvent'

// AUTO as the header and its panel show it: on or off, and the last thing it
// said about what it is doing.
export function useAuto() {
  const [auto, setAuto] = useState(false)
  const [autoLast, setAutoLast] = useState<any>({})
  useWailsEvent('auto_update', (e: any) => {
    const p = e?.data?.payload
    if (!p) return
    setAutoLast(p)
    setAuto(!!p.enabled)
  })
  const load = useEvent(() => {
    AutoService.Enabled().then(setAuto)
  })
  const setAutoEnabled = useEvent((on: boolean) => {
    setAuto(on)
    AutoService.SetEnabled(on)
  })
  return { auto, autoLast, setAuto, setAutoEnabled, load }
}

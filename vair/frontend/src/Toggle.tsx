// The on/off switch, one drawing for the whole program.
//
// A switch is not a checkbox and should not look like one: a switch turns a
// feature on, a checkbox picks an item out of a list. Both exist here on
// purpose — see Check.tsx for the other one.
//
// busy: the switch has been flipped and what it turns on is still starting (the
// DPI engine takes seconds). It shows the new position at once, with the thumb
// pulsing, so a click does not look ignored; clicks wait until it settles.
export default function Toggle({ on, onChange, busy }: { on: boolean; onChange: (v: boolean) => void; busy?: boolean }) {
  return (
    <label className={'toggle' + (busy ? ' busy' : '')} aria-busy={busy || undefined}>
      <input type="checkbox" checked={on} disabled={busy} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track" />
      <span className="toggle-thumb" />
    </label>
  )
}

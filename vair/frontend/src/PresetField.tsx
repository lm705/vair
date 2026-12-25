// An address chosen from a list, or the user's own: the list with "own" at its
// end and, once that is picked, a field under it. The DNS servers and the test
// addresses in Settings.
//
// The field is saved when it is left. What the program cannot use stays as
// typed, with the reason under it, and is not saved; an emptied field goes back
// to the list — to its default, or, when nothing of the user's own was stored,
// to what was chosen before.
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import Select from './Select'

export type Preset = { url: string; label: string }

const OWN = '__own'

export default function PresetField({
  label,
  presets,
  value,
  onSave,
  placeholder,
  problem,
  tt,
}: {
  label: ReactNode
  presets: Preset[] // as shown; an empty url is the default
  value: string
  onSave: (v: string) => void
  placeholder: string
  problem: (v: string) => string // why an address cannot be used; '' when it can
  tt: (en: string) => string
}) {
  const own = value !== '' && !presets.some((p) => p.url === value)
  const [open, setOpen] = useState(own)
  const [txt, setTxt] = useState(own ? value : '')
  // The address the reason under the field is for: the one last left there.
  const [left, setLeft] = useState(own ? value : '')
  const why = left && problem(left)
  // Changed elsewhere — by the web interface, by an import.
  useEffect(() => {
    setOpen(own)
    setTxt(own ? value : '')
    setLeft(own ? value : '')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value])
  return (
    <>
      <div className="modal-row" style={{ display: 'block', marginBottom: 12 }}>
        <span className="modal-row-label" style={{ display: 'block', marginBottom: 4 }}>
          {label}
        </span>
        <Select
          className="modal-input"
          style={{ marginBottom: 0 }}
          value={open ? OWN : value}
          onChange={(e) => {
            const v = e.target.value
            setOpen(v === OWN)
            setLeft('')
            if (v !== OWN) onSave(v)
          }}
        >
          {presets.map((p) => (
            <option key={p.url} value={p.url}>
              {p.label}
            </option>
          ))}
          <option value={OWN}>{tt('Own address…')}</option>
        </Select>
      </div>
      {open && (
        <div className="modal-row row-cont" style={{ display: 'block', marginBottom: 12 }}>
          <input
            className="modal-input"
            style={{ marginBottom: 0 }}
            placeholder={placeholder}
            value={txt}
            autoFocus={!own}
            onChange={(e) => setTxt(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') e.currentTarget.blur()
            }}
            onBlur={() => {
              const v = txt.trim()
              setLeft(v)
              if (v !== '' && problem(v)) return
              if (v === '') {
                setOpen(false)
                if (own) onSave('')
              } else if (v !== value) onSave(v)
            }}
          />
          {why && (
            <div className="port-status" style={{ color: 'var(--red)', margin: '6px 0 0' }}>
              {why}
            </div>
          )}
        </div>
      )}
    </>
  )
}

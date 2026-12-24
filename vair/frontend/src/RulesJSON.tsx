import { useEffect, useRef, useState } from 'react'
import { SettingsService } from '../bindings/vair/internal/services'

// The JSON rules (internal/enginecfg rules_json.go): an array of xray routing rules, edited
// as text and saved when the field is left. What the program makes of it is
// shown as it is typed — how many rules it takes, what is wrong with the text,
// and which rules it leaves out and why — read by the core the way a
// connection will read it.
export default function RulesJSON({
  value,
  onSave,
  onText,
  tt,
}: {
  value: string
  onSave: (text: string) => void
  // onText hears the text as typed, before it is saved; null once the editor
  // is gone.
  onText?: (text: string | null) => void
  tt: (s: string) => string
}) {
  const [text, setText] = useState(value || '')
  const [check, setCheck] = useState<{ rules: number; error?: string; warnings?: string[] } | null>(null)
  // Changed elsewhere, by the web interface: taken unless this copy is being
  // edited.
  const was = useRef(value || '')
  useEffect(() => {
    const before = was.current
    was.current = value || ''
    setText((t) => (t === before ? value || '' : t))
  }, [value])
  // Braces, not an arrow returning the call: whatever an effect returns is
  // taken for its cleanup and called later.
  useEffect(() => {
    onText?.(text)
  }, [text])
  useEffect(
    () => () => {
      onText?.(null)
    },
    [],
  )
  useEffect(() => {
    let gone = false
    const h = setTimeout(() => {
      SettingsService.CheckRulesJSON(text).then((c: any) => {
        if (!gone) setCheck(c || null)
      })
    }, 250)
    return () => {
      gone = true
      clearTimeout(h)
    }
  }, [text])
  return (
    <div className="modal-row" style={{ display: 'block' }}>
      <textarea
        className="modal-input"
        spellCheck={false}
        value={text}
        placeholder={'[\n  {"network": "udp", "port": "443", "outboundTag": "block"},\n  {"domain": ["domain:example.com"], "outboundTag": "proxy"}\n]'}
        onChange={(e) => setText(e.target.value)}
        onBlur={() => {
          if (text !== (value || '')) onSave(text)
        }}
        style={{
          width: '100%', minHeight: 180, resize: 'vertical', marginBottom: 0,
          fontFamily: 'var(--font-mono, monospace)', fontSize: 'var(--modal-fs-base)', lineHeight: 1.45,
          whiteSpace: 'pre', overflowX: 'auto',
          // The app turns text selection off everywhere; a text box has to be
          // selectable to be edited or copied.
          userSelect: 'text', WebkitUserSelect: 'text',
        }}
      />
      {check && (
        <div className="set-note" style={{ marginTop: 6, color: check.error ? 'var(--red)' : undefined }}>
          {check.error
            ? tt('The text is not rules — nothing of it is applied') + ': ' + check.error
            : tt('Rules applied') + ': ' + check.rules}
          {!check.error &&
            (check.warnings || []).map((w) => (
              <div key={w} style={{ color: 'var(--warn, #d9a441)' }}>
                {w}
              </div>
            ))}
        </div>
      )}
    </div>
  )
}

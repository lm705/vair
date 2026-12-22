import { useState } from 'react'
import CloseX from '../closex'
import type { TT } from './types'

// A QR code in a dialog. It is often opened from inside the tab's settings, so
// it stacks above them (modal-nested).
export default function QRModal({ src, onClose, tt }: { src: string; onClose: () => void; tt: TT }) {
  const [px, setPx] = useState(260) // the code's shown width, from its module count
  return (
    <div className="modal-overlay modal-nested" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* The title row every dialog has, with its ✕ — it used to be an OK
            button under the code. */}
        <div className="modal-head">
          <div className="modal-title">{tt('QR code')}</div>
          <CloseX onClick={onClose} title={tt('Close')} />
        </div>
        <div className="qr-wrap">
          {/* The image has eight pixels a module (core QRDataURL); a dense
              code — a long configuration — is shown large enough to scan,
              within the window. */}
          <img
            className="qr-img"
            src={src}
            alt="QR"
            style={{ width: px, height: px }}
            onLoad={(e) => {
              const modules = e.currentTarget.naturalWidth / 8
              const fit = Math.min(window.innerWidth * 0.9 - 40, window.innerHeight * 0.8 - 80)
              setPx(Math.round(Math.max(260, Math.min(modules * 3, fit))))
            }}
          />
        </div>
      </div>
    </div>
  )
}

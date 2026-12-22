import type { ToastState } from './useToast'

export default function Toast({ toast, onClose }: { toast: ToastState | null; onClose: () => void }) {
  if (!toast) return null
  return (
    <div className={'reload-toast' + (toast.fade ? ' fade' : '') + (toast.action ? ' has-act' : '')}>
      {toast.text}
      {toast.action && (
        <button
          className="btn sm toast-act"
          onClick={() => {
            onClose()
            toast.action?.run()
          }}
        >
          {toast.action.label}
        </button>
      )}
    </div>
  )
}

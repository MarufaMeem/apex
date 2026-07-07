import type { ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Info, XCircle, X } from 'lucide-react'

type AlertVariant = 'info' | 'success' | 'warning' | 'error'

const ALERT_CONFIG: Record<AlertVariant, { icon: typeof Info; classes: string }> = {
  info:    { icon: Info,           classes: 'bg-sky-50 border-sky-200 text-sky-800 dark:bg-sky-900/20 dark:border-sky-700 dark:text-sky-300' },
  success: { icon: CheckCircle2,   classes: 'bg-emerald-50 border-emerald-200 text-emerald-800 dark:bg-emerald-900/20 dark:border-emerald-700 dark:text-emerald-300' },
  warning: { icon: AlertTriangle,  classes: 'bg-amber-50 border-amber-200 text-amber-800 dark:bg-amber-900/20 dark:border-amber-700 dark:text-amber-300' },
  error:   { icon: XCircle,        classes: 'bg-rose-50 border-rose-200 text-rose-800 dark:bg-rose-900/20 dark:border-rose-700 dark:text-rose-300' },
}

interface AlertProps {
  variant?: AlertVariant
  title?: string
  children: ReactNode
  onClose?: () => void
}

export function Alert({ variant = 'info', title, children, onClose }: AlertProps) {
  const { icon: Icon, classes } = ALERT_CONFIG[variant]
  return (
    <div className={`flex gap-3 rounded-lg border p-4 ${classes}`} role="alert">
      <Icon size={18} className="mt-0.5 shrink-0" />
      <div className="flex-1 min-w-0">
        {title && <p className="font-semibold mb-1 text-sm">{title}</p>}
        <div className="text-sm">{children}</div>
      </div>
      {onClose && (
        <button onClick={onClose} className="shrink-0 hover:opacity-70 transition-opacity">
          <X size={16} />
        </button>
      )}
    </div>
  )
}

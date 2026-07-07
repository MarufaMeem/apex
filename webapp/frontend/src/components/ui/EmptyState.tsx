import type { ReactNode } from 'react'
import { Inbox } from 'lucide-react'

interface EmptyStateProps {
  icon?: ReactNode
  title: string
  description?: string
  action?: ReactNode
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-center gap-4">
      <div className="text-slate-300 dark:text-slate-600">
        {icon ?? <Inbox size={48} strokeWidth={1} />}
      </div>
      <div>
        <p className="text-sm font-semibold text-slate-700 dark:text-slate-300">{title}</p>
        {description && (
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-xs">{description}</p>
        )}
      </div>
      {action}
    </div>
  )
}

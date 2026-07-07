import type { ReactNode } from 'react'
import { Badge } from './Badge'

interface PageHeaderProps {
  title: string
  description?: string
  badge?: { label: string; variant?: 'default' | 'success' | 'warning' | 'danger' | 'info' | 'purple' }
  actions?: ReactNode
}

export function PageHeader({ title, description, badge, actions }: PageHeaderProps) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 mb-6">
      <div>
        <div className="flex items-center gap-2.5">
          <h1 className="text-xl font-bold text-slate-900 dark:text-white">{title}</h1>
          {badge && <Badge label={badge.label} variant={badge.variant} size="md" />}
        </div>
        {description && (
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400 max-w-2xl">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </div>
  )
}

import type { ReactNode } from 'react'
import { TrendingUp, TrendingDown, Minus } from 'lucide-react'
import { Card } from './Card'

interface MetricCardProps {
  title: string
  value: string | number
  subtitle?: string
  icon?: ReactNode
  trend?: { value: number; label: string }
  accent?: 'default' | 'emerald' | 'rose' | 'amber' | 'sky' | 'violet'
}

const ACCENT_CLASSES: Record<NonNullable<MetricCardProps['accent']>, string> = {
  default: 'bg-slate-100 dark:bg-slate-700 text-slate-600 dark:text-slate-300',
  emerald: 'bg-emerald-100 dark:bg-emerald-900/40 text-emerald-600 dark:text-emerald-400',
  rose:    'bg-rose-100 dark:bg-rose-900/40 text-rose-600 dark:text-rose-400',
  amber:   'bg-amber-100 dark:bg-amber-900/40 text-amber-600 dark:text-amber-400',
  sky:     'bg-sky-100 dark:bg-sky-900/40 text-sky-600 dark:text-sky-400',
  violet:  'bg-violet-100 dark:bg-violet-900/40 text-violet-600 dark:text-violet-400',
}

export function MetricCard({ title, value, subtitle, icon, trend, accent = 'default' }: MetricCardProps) {
  const trendUp = (trend?.value ?? 0) > 0
  const trendFlat = (trend?.value ?? 0) === 0
  const TrendIcon = trendFlat ? Minus : trendUp ? TrendingUp : TrendingDown

  return (
    <Card>
      <div className="flex items-start justify-between">
        <div className="flex-1 min-w-0">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wide">{title}</p>
          <p className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">{value}</p>
          {subtitle && <p className="mt-0.5 text-xs text-slate-400 dark:text-slate-500">{subtitle}</p>}
          {trend && (
            <p className={`mt-2 flex items-center gap-1 text-xs font-medium
              ${trendFlat ? 'text-slate-400' : trendUp ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
              <TrendIcon size={12} />
              <span>{Math.abs(trend.value)}% {trend.label}</span>
            </p>
          )}
        </div>
        {icon && (
          <div className={`p-2.5 rounded-lg ${ACCENT_CLASSES[accent]}`}>
            {icon}
          </div>
        )}
      </div>
    </Card>
  )
}

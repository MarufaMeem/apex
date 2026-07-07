import type { SecurityMode, TrustTier, RiskLevel } from '@/types'

interface BadgeProps {
  label: string
  variant?: 'default' | 'success' | 'warning' | 'danger' | 'info' | 'purple'
  size?: 'sm' | 'md'
}

const VARIANT_CLASSES: Record<NonNullable<BadgeProps['variant']>, string> = {
  default: 'bg-slate-100 text-slate-700 dark:bg-slate-700 dark:text-slate-300',
  success: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300',
  warning: 'bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-300',
  danger:  'bg-rose-100 text-rose-700 dark:bg-rose-900/40 dark:text-rose-300',
  info:    'bg-sky-100 text-sky-700 dark:bg-sky-900/40 dark:text-sky-300',
  purple:  'bg-violet-100 text-violet-700 dark:bg-violet-900/40 dark:text-violet-300',
}

export function Badge({ label, variant = 'default', size = 'sm' }: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center rounded-full font-medium
        ${size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1 text-sm'}
        ${VARIANT_CLASSES[variant]}`}
    >
      {label}
    </span>
  )
}

export function SecurityModeBadge({ mode }: { mode: SecurityMode }) {
  const MAP: Record<SecurityMode, { variant: BadgeProps['variant']; label: string }> = {
    ZKP:     { variant: 'purple', label: 'ZKP' },
    SD:      { variant: 'info',   label: 'SD' },
    DP:      { variant: 'info',   label: 'DP' },
    PLAIN:   { variant: 'default', label: 'Plain' },
    BLOCKED: { variant: 'danger', label: 'Blocked' },
  }
  const { variant, label } = MAP[mode]
  return <Badge label={label} variant={variant} />
}

export function TrustTierBadge({ tier }: { tier: TrustTier }) {
  const MAP: Record<TrustTier, BadgeProps['variant']> = {
    VERIFIED:    'success',
    ESTABLISHED: 'info',
    PROVISIONAL: 'warning',
    RESTRICTED:  'danger',
    UNTRUSTED:   'danger',
  }
  return <Badge label={tier} variant={MAP[tier]} />
}

export function RiskLevelBadge({ level }: { level: RiskLevel }) {
  const MAP: Record<RiskLevel, BadgeProps['variant']> = {
    CRITICAL: 'danger',
    HIGH:     'danger',
    MEDIUM:   'warning',
    LOW:      'info',
    MINIMAL:  'success',
  }
  return <Badge label={level} variant={MAP[level]} />
}

type Status = 'active' | 'stub' | 'memory' | 'error' | 'unknown'

const STATUS_CONFIG: Record<Status, { dot: string; label: string }> = {
  active:  { dot: 'bg-emerald-500', label: 'Active' },
  stub:    { dot: 'bg-amber-400',   label: 'Stub' },
  memory:  { dot: 'bg-sky-400',     label: 'In-Memory' },
  error:   { dot: 'bg-rose-500',    label: 'Error' },
  unknown: { dot: 'bg-slate-400',   label: 'Unknown' },
}

interface StatusIndicatorProps {
  status: Status | string
  showLabel?: boolean
  size?: 'sm' | 'md'
}

export function StatusIndicator({ status, showLabel = true, size = 'sm' }: StatusIndicatorProps) {
  const cfg = STATUS_CONFIG[status as Status] ?? STATUS_CONFIG.unknown
  const dotSize = size === 'sm' ? 'w-2 h-2' : 'w-3 h-3'
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`rounded-full animate-pulse ${dotSize} ${cfg.dot}`} />
      {showLabel && (
        <span className="text-xs text-slate-500 dark:text-slate-400">{cfg.label}</span>
      )}
    </span>
  )
}

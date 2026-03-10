import type { CheckStatusItem } from '../lib/api'

const CATEGORIES = [
  'INJECTION',
  'AUTH & ACCESS',
  'DATA & SECRETS',
  'CONFIGURATION',
  'INFRASTRUCTURE',
  'APPLICATION',
  'ADVANCED',
  'AI ANALYSIS',
] as const

function CheckDot({ status }: { status: string }) {
  return (
    <span className={`inline-block w-2 h-2 rounded-full shrink-0 transition-all ${
      status === 'pending' ? 'border border-text-tertiary/30 bg-transparent' :
      status === 'running' ? 'bg-severity-medium/60 animate-pulse ring-2 ring-severity-medium/15' :
      status === 'passed' ? 'bg-accent' :
      status === 'failed' ? 'bg-severity-high' :
      'bg-severity-critical'
    }`} />
  )
}

function FindingsBadge({ count }: { count: number }) {
  if (count === 0) return null
  return (
    <span className="inline-flex items-center justify-center min-w-[18px] h-[18px] px-1 rounded-full text-[10px] font-semibold bg-severity-high/12 text-severity-high border border-severity-high/15 ml-auto shrink-0 tabular-nums">
      {count}
    </span>
  )
}

export default function SecurityTests({ checks }: { checks: CheckStatusItem[] }) {
  const completedCount = checks.filter((c) => c.status === 'passed' || c.status === 'failed' || c.status === 'error').length
  const totalCount = checks.length

  const grouped = new Map<string, CheckStatusItem[]>()
  for (const cat of CATEGORIES) {
    grouped.set(cat, [])
  }
  for (const check of checks) {
    const items = grouped.get(check.category)
    if (items) items.push(check)
  }

  return (
    <div className="bg-card border border-card-border rounded-xl flex flex-col h-full overflow-hidden">
      <div className="px-4 py-2.5 border-b border-card-border shrink-0 flex items-center justify-between">
        <h3 className="text-xs font-semibold text-text flex items-center gap-2">
          <svg width="12" height="12" viewBox="0 0 12 12" fill="none" className="text-text-tertiary">
            <path d="M6 1L10.5 3v3.5c0 2.5-2 4.5-4.5 5.5-2.5-1-4.5-3-4.5-5.5V3L6 1z" stroke="currentColor" strokeWidth="1" strokeLinejoin="round"/>
            <path d="M4.5 6l1.2 1.2L8 5" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
          Security Tests
        </h3>
        <span className="text-[10px] text-text-tertiary tabular-nums font-mono">
          {completedCount}/{totalCount}
        </span>
      </div>
      <div className="flex-1 overflow-y-auto px-3 py-2 min-h-0">
        {checks.length === 0 ? (
          <div className="text-xs text-text-tertiary text-center py-8">
            Initializing checks...
          </div>
        ) : (
          <div className="space-y-3">
            {CATEGORIES.map((cat) => {
              const items = grouped.get(cat) || []
              if (items.length === 0) return null
              const catFindings = items.reduce((sum, c) => sum + c.findingsCount, 0)
              return (
                <div key={cat}>
                  <div className="flex items-center gap-2 px-1 mb-1">
                    <h4 className="text-[9px] uppercase tracking-wider text-text-tertiary font-semibold">
                      {cat}
                    </h4>
                    {catFindings > 0 && (
                      <span className="text-[9px] text-severity-high/60 tabular-nums font-mono">
                        {catFindings}
                      </span>
                    )}
                  </div>
                  <div className="space-y-px">
                    {items.map((check) => (
                      <div
                        key={check.name}
                        className="flex items-center gap-2 px-1.5 py-1.5 rounded-lg hover:bg-card-hover/50 transition-colors group"
                        data-tooltip={check.name}
                      >
                        <CheckDot status={check.status} />
                        <span className={`text-[11px] truncate flex-1 ${
                          check.status === 'running' ? 'text-severity-medium' :
                          check.status === 'failed' ? 'text-text/90' :
                          check.status === 'passed' ? 'text-text-secondary/70' :
                          'text-text-tertiary'
                        }`}>
                          {check.name}
                        </span>
                        <FindingsBadge count={check.findingsCount} />
                      </div>
                    ))}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}

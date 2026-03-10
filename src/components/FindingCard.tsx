import { useState } from 'react'
import type { Finding } from '../lib/api'
import SeverityBadge from './SeverityBadge'

export default function FindingCard({ finding, locked }: { finding: Finding; locked?: boolean }) {
  const [expanded, setExpanded] = useState(false)

  if (locked || finding.locked) {
    return (
      <div className="bg-card border border-card-border rounded-xl p-4 relative overflow-hidden">
        <div className="flex items-start gap-3">
          <div className="pt-0.5">
            <SeverityBadge severity={finding.severity} />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <div className="h-3.5 bg-panel-border rounded-md w-48" />
              <div className="h-3.5 bg-panel-border rounded-md w-24" />
            </div>
            <div className="flex items-center gap-2 mt-2">
              <div className="h-2.5 bg-panel-border/60 rounded-md w-20" />
              <div className="h-2.5 bg-panel-border/60 rounded-md w-16" />
            </div>
            <div className="mt-3 space-y-1.5">
              <div className="h-2.5 bg-panel-border/40 rounded-md w-full" />
              <div className="h-2.5 bg-panel-border/40 rounded-md w-3/4" />
              <div className="h-2.5 bg-panel-border/40 rounded-md w-5/6" />
            </div>
          </div>
        </div>
        <div className="absolute inset-0 bg-gradient-to-r from-transparent via-transparent to-card/80 backdrop-blur-[2px]" />
      </div>
    )
  }

  return (
    <div className="bg-card border border-card-border rounded-xl p-4 hover:border-accent/10 transition-all animate-fade-in">
      <div className="flex items-start gap-3">
        <div className="pt-0.5">
          <SeverityBadge severity={finding.severity} />
        </div>
        <div className="flex-1 min-w-0">
          <h3 className="text-sm font-semibold text-text leading-tight">
            {finding.title}
          </h3>
          <div className="flex items-center gap-2 mt-1.5">
            <span className="text-[11px] text-text-secondary">{finding.category}</span>
            {finding.cwe_id && (
              <>
                <span className="text-text-tertiary/30">|</span>
                <span className="text-[11px] text-text-tertiary font-mono">{finding.cwe_id}</span>
              </>
            )}
          </div>
          <p className="text-xs text-text-secondary mt-2 leading-relaxed">
            {finding.description}
          </p>

          {(finding.evidence || finding.remediation) && (
            <button
              onClick={() => setExpanded(!expanded)}
              className="text-[11px] text-accent/80 hover:text-accent mt-3 cursor-pointer transition-colors font-medium"
            >
              {expanded ? '- Hide details' : '+ Show details'}
            </button>
          )}

          {expanded && (
            <div className="mt-3 space-y-3 border-t border-panel-border pt-3 animate-fade-in">
              {finding.evidence && (
                <div>
                  <h4 className="text-[10px] font-semibold text-text-tertiary uppercase tracking-wider mb-1.5">
                    Evidence
                  </h4>
                  <pre className="text-[11px] text-text-secondary bg-bg-elevated rounded-xl p-3 overflow-x-auto whitespace-pre-wrap break-all font-mono border border-panel-border">
                    {finding.evidence}
                  </pre>
                </div>
              )}
              {finding.remediation && (
                <div className="glass-subtle rounded-xl p-3.5 border-accent/10">
                  <h4 className="text-[10px] font-semibold text-accent uppercase tracking-wider mb-1.5">
                    How to Fix
                  </h4>
                  <p className="text-xs text-text-secondary leading-relaxed">
                    {finding.remediation}
                  </p>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

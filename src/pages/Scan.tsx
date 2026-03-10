import { useEffect, useState, useRef, useMemo } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { getScan, getScanEvents, getRiskScore, type ScanResult, type Finding, type ScanEvent, type CheckStatusItem } from '../lib/api'
import SeverityBadge from '../components/SeverityBadge'
import FindingCard from '../components/FindingCard'
import ActivityLog from '../components/ActivityLog'
import SecurityTests from '../components/SecurityTests'

type Severity = Finding['severity']

const severityOrder: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

const severityBoxStyles: Record<Severity, string> = {
  CRITICAL: 'border-severity-critical/30',
  HIGH: 'border-severity-high/30',
  MEDIUM: 'border-severity-medium/30',
  LOW: 'border-severity-low/30',
  INFO: 'border-severity-info/30',
}

const severityTextStyles: Record<Severity, string> = {
  CRITICAL: 'text-severity-critical',
  HIGH: 'text-severity-high',
  MEDIUM: 'text-severity-medium',
  LOW: 'text-severity-low',
  INFO: 'text-severity-info',
}

const severityBgStyles: Record<Severity, string> = {
  CRITICAL: 'bg-severity-critical',
  HIGH: 'bg-severity-high',
  MEDIUM: 'bg-severity-medium',
  LOW: 'bg-severity-low',
  INFO: 'bg-severity-info',
}

const severityPillBg: Record<Severity, string> = {
  CRITICAL: 'bg-severity-critical/10 border-severity-critical/20',
  HIGH: 'bg-severity-high/10 border-severity-high/20',
  MEDIUM: 'bg-severity-medium/10 border-severity-medium/20',
  LOW: 'bg-severity-low/10 border-severity-low/20',
  INFO: 'bg-severity-info/10 border-severity-info/20',
}

function formatDate(iso: string) {
  return new Date(iso).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function formatDuration(ms?: number) {
  if (!ms) return '-'
  if (ms < 1000) return `${ms}ms`
  const secs = ms / 1000
  if (secs < 60) return `${secs.toFixed(1)}s`
  const mins = Math.floor(secs / 60)
  const remainingSecs = Math.round(secs % 60)
  return `${mins}m ${remainingSecs}s`
}

function groupBySeverity(findings: Finding[]): Record<Severity, Finding[]> {
  const groups: Record<Severity, Finding[]> = {
    CRITICAL: [], HIGH: [], MEDIUM: [], LOW: [], INFO: [],
  }
  for (const f of findings) {
    groups[f.severity].push(f)
  }
  return groups
}

const GEMINI_COST = { input: 0.15, output: 0.60 }

function estimateCost(tokens: { input: number; output: number }): number {
  return (tokens.input / 1_000_000) * GEMINI_COST.input + (tokens.output / 1_000_000) * GEMINI_COST.output
}

type ViewMode = 'live' | 'report'

// ─── Circular Progress Ring ────────────────────────────────────────────────
function ProgressRing({ progress, size = 36, stroke = 3 }: {
  progress: { completed: number; total: number }
  size?: number
  stroke?: number
}) {
  const radius = (size - stroke) / 2
  const circumference = 2 * Math.PI * radius
  const pct = progress.total > 0 ? progress.completed / progress.total : 0
  const offset = circumference * (1 - pct)

  return (
    <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle
          cx={size / 2} cy={size / 2} r={radius}
          className="progress-ring-track"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2} cy={size / 2} r={radius}
          className="progress-ring-fill"
          stroke="var(--color-accent)"
          strokeWidth={stroke}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <span className="absolute text-[9px] font-bold text-accent tabular-nums font-mono">
        {Math.round(pct * 100)}
      </span>
    </div>
  )
}

export default function Scan() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [scan, setScan] = useState<ScanResult | null>(null)
  const [error, setError] = useState('')
  const [events, setEvents] = useState<ScanEvent[]>([])
  const [checksStatus, setChecksStatus] = useState<CheckStatusItem[]>([])
  const [viewMode, setViewMode] = useState<ViewMode>('live')
  const [copied, setCopied] = useState(false)
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const eventsIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const lastEventIdRef = useRef<string | undefined>(undefined)

  const syntheticChecks = useMemo(() => {
    const checkMap = new Map<string, CheckStatusItem>()
    for (const event of events) {
      if (event.type === 'check_start' && event.message.includes('AI analyzing:')) {
        const name = event.message.replace('AI analyzing: ', '')
        checkMap.set(name, { name, category: 'AI ANALYSIS', status: 'running', findingsCount: 0 })
      }
      if (event.type === 'check_complete') {
        const count = event.data?.findingsCount || 0
        for (const [, ch] of checkMap) {
          if (ch.status === 'running') {
            ch.status = count > 0 ? 'failed' : 'passed'
            ch.findingsCount = count
            break
          }
        }
      }
    }
    return [...checkMap.values()]
  }, [events])

  const tokenUsage = useMemo(() => {
    let input = 0
    let output = 0
    let aiCalls = 0
    for (const event of events) {
      if (event.data?.tokensUsed) {
        input += event.data.tokensUsed.input || 0
        output += event.data.tokensUsed.output || 0
        aiCalls++
      }
    }
    return { input, output, aiCalls }
  }, [events])

  useEffect(() => {
    if (!id) return

    getScan(id)
      .then((data) => {
        setScan(data)
        if (data.events) setEvents(data.events)
      })
      .catch((e) => setError(e.message))

    intervalRef.current = setInterval(() => {
      getScan(id)
        .then((data) => {
          setScan(data)
          if (data.status === 'completed' || data.status === 'failed') {
            if (intervalRef.current) clearInterval(intervalRef.current)
            if (eventsIntervalRef.current) clearInterval(eventsIntervalRef.current)
            setViewMode('report')
          }
        })
        .catch(() => {})
    }, 2000)

    eventsIntervalRef.current = setInterval(() => {
      getScanEvents(id, lastEventIdRef.current)
        .then((data) => {
          if (data.events.length > 0) {
            setEvents((prev) => [...prev, ...data.events])
            lastEventIdRef.current = data.events[data.events.length - 1].id
          }
          if (data.checksStatus) setChecksStatus(data.checksStatus)
        })
        .catch(() => {})
    }, 800)

    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current)
      if (eventsIntervalRef.current) clearInterval(eventsIntervalRef.current)
    }
  }, [id])

  if (error) {
    return (
      <div className="p-8 animate-fade-in">
        <p className="text-severity-critical text-sm">{error}</p>
        <button onClick={() => navigate('/')} className="text-text-secondary text-xs mt-4 hover:text-text cursor-pointer">
          Back
        </button>
      </div>
    )
  }

  if (!scan) {
    return (
      <div className="flex items-center justify-center h-screen">
        <div className="flex items-center gap-3 text-text-secondary text-sm animate-fade-in">
          <svg className="w-4 h-4 animate-ring-spin text-accent" viewBox="0 0 16 16" fill="none">
            <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="2" strokeOpacity="0.2"/>
            <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
          </svg>
          Loading scan...
        </div>
      </div>
    )
  }

  const isRunning = scan.status === 'pending' || scan.status === 'running'
  const grouped = groupBySeverity(scan.findings)
  const summaryKeys = ['critical', 'high', 'medium', 'low', 'info'] as const
  const risk = scan.status === 'completed' ? getRiskScore(scan.summary) : null
  const freeCount = scan.freeCount ?? 2
  const isLocked = scan.locked ?? false
  const lockedCount = scan.lockedCount ?? 0
  const progress = scan.progress

  const effectiveChecks = checksStatus.length > 0
    ? checksStatus
    : syntheticChecks.length > 0
    ? syntheticChecks
    : scan.checks.map(c => ({
        name: c.name,
        category: c.category,
        status: c.status,
        findingsCount: c.findingsCount,
      }))

  function generateReportText(): string {
    if (!scan) return ''
    const lines: string[] = []
    lines.push(`# Security Report — ${scan.url}`)
    lines.push(`Date: ${formatDate(scan.startedAt)}`)
    lines.push(`Duration: ${formatDuration(scan.durationMs)}`)
    lines.push(`Status: ${scan.status}`)
    if (risk) lines.push(`Risk: ${risk.level} (score ${risk.score})`)
    lines.push('')
    lines.push(`## Summary`)
    lines.push(`Total: ${scan.summary.total} | Critical: ${scan.summary.critical} | High: ${scan.summary.high} | Medium: ${scan.summary.medium} | Low: ${scan.summary.low} | Info: ${scan.summary.info}`)
    lines.push('')

    if (scan.findings.length > 0) {
      lines.push(`## Findings`)
      lines.push('')
      for (const sev of severityOrder) {
        const items = grouped[sev]
        if (items.length === 0) continue
        for (const f of items) {
          if (f.locked) continue
          lines.push(`### [${f.severity}] ${f.title}`)
          lines.push(`Category: ${f.category}`)
          if (f.cwe_id) lines.push(`CWE: ${f.cwe_id}`)
          lines.push(``)
          lines.push(`**Description:** ${f.description}`)
          lines.push(``)
          lines.push(`**Evidence:** ${f.evidence}`)
          lines.push(``)
          lines.push(`**Remediation:** ${f.remediation}`)
          lines.push(``)
          lines.push(`---`)
          lines.push(``)
        }
      }
    }

    return lines.join('\n')
  }

  async function handleCopyReport() {
    const text = generateReportText()
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = text
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
  }

  async function handleStop() {
    if (!id) return
    try {
      await fetch(`/api/scan/${id}/stop`, { method: 'POST' })
      const data = await getScan(id)
      setScan(data)
    } catch { /* ignore */ }
  }

  return (
    <div className="h-screen flex flex-col bg-bg">
      {/* ─── Top Header ──────────────────────────────────────────────────── */}
      <div className="shrink-0 border-b border-card-border glass">
        <div className="px-5 py-3">
          {/* Row 1: URL + Progress Ring + Actions */}
          <div className="flex items-center justify-between gap-4">
            <div className="min-w-0 flex items-center gap-3">
              {/* Progress Ring or Status Dot */}
              {isRunning && progress ? (
                <ProgressRing progress={progress} />
              ) : (
                <div className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                  scan.status === 'completed' ? 'bg-accent' :
                  scan.status === 'failed' ? 'bg-severity-critical' :
                  'bg-text-tertiary'
                }`} />
              )}

              <div className="min-w-0">
                <h1 className="text-sm font-semibold text-text truncate">{scan.url}</h1>
                <div className="flex items-center gap-2 text-[11px] text-text-tertiary mt-0.5">
                  <span>{formatDate(scan.startedAt)}</span>
                  {scan.durationMs && (
                    <>
                      <span className="text-panel-border">|</span>
                      <span className="font-mono tabular-nums">{formatDuration(scan.durationMs)}</span>
                    </>
                  )}
                  {risk && (
                    <>
                      <span className="text-panel-border">|</span>
                      <span className={`font-semibold ${risk.color}`}>
                        {risk.level} ({risk.score})
                      </span>
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              {tokenUsage.aiCalls > 0 && (
                <span className="text-[10px] text-text-tertiary tabular-nums font-mono">
                  {tokenUsage.aiCalls} AI ~ ${estimateCost(tokenUsage).toFixed(4)}
                </span>
              )}
              <StatusBadge status={scan.status} />
              {isRunning && (
                <button
                  onClick={handleStop}
                  className="px-3 py-1.5 text-xs font-medium border border-severity-critical/20 text-severity-critical/80 rounded-lg hover:bg-severity-critical/10 hover:text-severity-critical transition-all cursor-pointer"
                >
                  <svg width="10" height="10" viewBox="0 0 10 10" fill="currentColor" className="inline mr-1.5 -mt-px">
                    <rect x="2" y="2" width="6" height="6" rx="1"/>
                  </svg>
                  Stop
                </button>
              )}
            </div>
          </div>

          {/* Row 2: Severity Pills */}
          <div className="flex items-center gap-1.5 mt-2.5">
            {severityOrder.map((sev, i) => {
              const count = scan.summary[summaryKeys[i]]
              return (
                <div key={sev} className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all ${
                  count > 0 ? severityPillBg[sev] : 'border-transparent'
                }`}>
                  <span className={`text-sm font-bold tabular-nums ${count > 0 ? severityTextStyles[sev] : 'text-text-tertiary/40'}`}>
                    {count}
                  </span>
                  <span className={`text-[9px] uppercase tracking-wide ${count > 0 ? 'text-text-secondary/60' : 'text-text-tertiary/30'}`}>
                    {sev}
                  </span>
                </div>
              )
            })}
            <div className="ml-auto flex items-center gap-3 text-[11px] text-text-tertiary">
              <span>
                <span className="text-text-secondary font-medium tabular-nums font-mono">{scan.findings.length}</span> findings
              </span>
              <span>
                <span className="text-text-secondary font-medium tabular-nums font-mono">{events.length}</span> events
              </span>
            </div>
          </div>

          {/* Row 3: Current check label (when running) */}
          {isRunning && progress?.currentCheck && (
            <div className="mt-2 text-[11px] text-text-tertiary flex items-center gap-2">
              <svg className="w-3 h-3 animate-ring-spin text-accent" viewBox="0 0 16 16" fill="none">
                <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="2" strokeOpacity="0.2"/>
                <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
              </svg>
              <span>{progress.currentCheck}</span>
              <span className="ml-auto font-mono tabular-nums text-[10px]">{progress.completed}/{progress.total}</span>
            </div>
          )}

          {/* View mode tabs */}
          {scan.status === 'completed' && (
            <div className="flex items-center gap-1 mt-2.5 -mb-0.5">
              <button
                onClick={() => setViewMode('report')}
                className={`px-3.5 py-1.5 rounded-t-lg text-xs cursor-pointer transition-all ${
                  viewMode === 'report'
                    ? 'bg-bg text-accent font-medium border-t border-x border-card-border'
                    : 'text-text-tertiary hover:text-text-secondary'
                }`}
              >
                Report
              </button>
              <button
                onClick={() => setViewMode('live')}
                className={`px-3.5 py-1.5 rounded-t-lg text-xs cursor-pointer transition-all ${
                  viewMode === 'live'
                    ? 'bg-bg text-accent font-medium border-t border-x border-card-border'
                    : 'text-text-tertiary hover:text-text-secondary'
                }`}
              >
                Activity
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Failed state */}
      {scan.status === 'failed' && scan.error && (
        <div className="px-5 pt-4">
          <div className="bg-severity-critical/8 border border-severity-critical/15 rounded-xl p-4 animate-fade-in">
            <p className="text-sm text-severity-critical font-medium">Scan Failed</p>
            <p className="text-xs text-text-secondary mt-1">{scan.error}</p>
          </div>
        </div>
      )}

      {/* ─── Main Content ────────────────────────────────────────────────── */}
      <div className="flex-1 min-h-0 overflow-hidden">
        {/* Live View */}
        {(isRunning || (scan.status === 'completed' && viewMode === 'live')) && (
          <div className="h-full grid grid-cols-[220px_1fr] gap-0">
            {/* Security Tests Panel */}
            <div className="h-full overflow-hidden border-r border-card-border p-2">
              <SecurityTests checks={effectiveChecks} />
            </div>

            {/* Activity Log — full height */}
            <div className="h-full overflow-hidden p-2">
              <ActivityLog events={events} />
            </div>
          </div>
        )}

        {/* Report View */}
        {scan.status === 'completed' && viewMode === 'report' && (
          <div className="h-full overflow-y-auto">
            <div className="max-w-4xl mx-auto px-6 py-6">
              {/* Risk Score Card */}
              {risk && (
                <div className={`glass rounded-2xl p-6 mb-6 border ${
                  risk.level === 'CRITICAL' ? 'border-severity-critical/20' :
                  risk.level === 'HIGH' ? 'border-severity-high/20' :
                  risk.level === 'MODERATE' ? 'border-severity-medium/20' :
                  'border-accent/20'
                }`}>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-[10px] text-text-tertiary uppercase tracking-wider mb-1">Security Score</p>
                      <p className={`text-3xl font-bold tabular-nums font-mono ${risk.color}`}>{risk.score}</p>
                      <p className={`text-sm font-semibold mt-1 ${risk.color}`}>{risk.level} RISK</p>
                    </div>
                    <div className="text-right space-y-1">
                      <p className="text-xs text-text-secondary"><span className="font-mono tabular-nums">{scan.summary.total}</span> findings</p>
                      <p className="text-xs text-text-secondary"><span className="font-mono tabular-nums">{scan.checks.length}</span> checks ran</p>
                      <p className="text-xs text-text-secondary font-mono tabular-nums">{formatDuration(scan.durationMs)}</p>
                    </div>
                  </div>

                  {scan.summary.total > 0 && (
                    <>
                      <div className="mt-5 flex h-2 rounded-full overflow-hidden bg-panel-border">
                        {severityOrder.map((sev, i) => {
                          const count = scan.summary[summaryKeys[i]]
                          if (count === 0) return null
                          const pct = (count / scan.summary.total) * 100
                          return (
                            <div key={sev} className={`${severityBgStyles[sev]} transition-all`} style={{ width: `${pct}%` }} />
                          )
                        })}
                      </div>
                      <div className="flex gap-4 mt-2">
                        {severityOrder.map((sev, i) => {
                          const count = scan.summary[summaryKeys[i]]
                          if (count === 0) return null
                          return (
                            <span key={sev} className={`text-xs ${severityTextStyles[sev]}`}>
                              <span className="font-mono tabular-nums">{count}</span> {sev.toLowerCase()}
                            </span>
                          )
                        })}
                      </div>
                    </>
                  )}
                </div>
              )}

              {/* Severity Summary Boxes */}
              <div className="grid grid-cols-5 gap-2 mb-6">
                {severityOrder.map((sev, i) => {
                  const key = summaryKeys[i]
                  const count = scan.summary[key]
                  return (
                    <div key={sev} className={`bg-card border-l-2 ${severityBoxStyles[sev]} border-t border-r border-b border-t-card-border border-r-card-border border-b-card-border rounded-xl p-4 text-center`}>
                      <div className={`text-2xl font-bold tabular-nums font-mono ${severityTextStyles[sev]}`}>{count}</div>
                      <div className="text-[10px] text-text-tertiary mt-1 uppercase tracking-wider">{sev}</div>
                    </div>
                  )
                })}
              </div>

              {/* Executive Summary */}
              <div className="bg-card border border-card-border rounded-xl p-5 mb-6">
                <h2 className="text-[10px] uppercase tracking-wider text-text-tertiary font-semibold mb-3">
                  Executive Summary
                </h2>
                <p className="text-sm text-text-secondary leading-relaxed">
                  {scan.summary.critical > 0
                    ? `Critical vulnerabilities detected on ${scan.url}. Immediate action required. ${scan.summary.critical} critical and ${scan.summary.high} high severity issues found that could lead to data breach or system compromise.`
                    : scan.summary.high > 0
                    ? `High severity vulnerabilities found on ${scan.url}. ${scan.summary.high} high severity issues require prompt attention to prevent potential exploitation.`
                    : scan.summary.medium > 0
                    ? `Moderate security posture for ${scan.url}. ${scan.summary.medium} medium severity issues found. While no critical risks were identified, improvements are recommended.`
                    : `Good security posture for ${scan.url}. Only minor issues detected. Continue monitoring and apply recommended improvements.`
                  }
                </p>
                {scan.summary.total > 0 && (
                  <div className="mt-3 pt-3 border-t border-panel-border">
                    <p className="text-[10px] text-text-tertiary font-semibold uppercase tracking-wider mb-2">Top Priorities</p>
                    <ol className="list-decimal list-inside space-y-1">
                      {scan.findings.filter(f => !f.locked).slice(0, 3).map((f, i) => (
                        <li key={i} className="text-xs text-text-secondary">
                          <span className={severityTextStyles[f.severity]}>[{f.severity}]</span> {f.title}
                        </li>
                      ))}
                    </ol>
                  </div>
                )}
              </div>

              {/* AI Cost Summary */}
              {tokenUsage.aiCalls > 0 && (
                <div className="glass-subtle rounded-xl p-5 mb-6">
                  <h2 className="text-[10px] uppercase tracking-wider text-text-tertiary font-semibold mb-3">
                    AI Analysis — Gemini 2.5 Flash
                  </h2>
                  <div className="flex items-center gap-6">
                    <div>
                      <p className="text-lg font-bold text-text font-mono tabular-nums">${estimateCost(tokenUsage).toFixed(4)}</p>
                      <p className="text-[10px] text-text-tertiary mt-0.5">Estimated cost</p>
                    </div>
                    <div className="text-xs text-text-secondary space-y-0.5">
                      <p><span className="font-mono text-text tabular-nums">{tokenUsage.aiCalls}</span> AI calls</p>
                      <p><span className="font-mono text-text tabular-nums">{((tokenUsage.input + tokenUsage.output) / 1000).toFixed(1)}K</span> total tokens</p>
                    </div>
                  </div>
                </div>
              )}

              {/* Findings */}
              {scan.findings.length > 0 ? (
                <div className="mb-6">
                  <div className="flex items-center justify-between mb-4">
                    <h2 className="text-[10px] uppercase tracking-wider text-text-tertiary font-semibold">
                      Findings ({scan.summary.total})
                      {isLocked && (
                        <span className="ml-2 text-severity-medium normal-case">
                          — {freeCount} free, {lockedCount} locked
                        </span>
                      )}
                    </h2>
                    <button
                      onClick={handleCopyReport}
                      className="text-[11px] text-text-tertiary hover:text-text border border-card-border hover:border-accent/30 px-3 py-1.5 rounded-lg cursor-pointer transition-all"
                    >
                      {copied ? 'Copied!' : 'Copy Report'}
                    </button>
                  </div>
                  <div className="space-y-6">
                    {severityOrder.map((sev) => {
                      const findings = grouped[sev]
                      if (findings.length === 0) return null
                      return (
                        <div key={sev}>
                          <h3 className={`text-xs font-semibold uppercase tracking-wider mb-2 ${severityTextStyles[sev]}`}>
                            {sev} ({findings.length})
                          </h3>
                          <div className="space-y-2">
                            {findings.map((f) => (
                              <FindingCard key={f.id} finding={f} locked={f.locked} />
                            ))}
                          </div>
                        </div>
                      )
                    })}
                  </div>

                  {isLocked && (
                    <div className="mt-8 glass rounded-2xl p-6 text-center border-accent/15">
                      <p className="text-lg font-bold text-text mb-2">
                        Unlock Full Report
                      </p>
                      <p className="text-sm text-text-secondary mb-4">
                        {lockedCount} more vulnerabilities found. Get the complete report with detailed evidence, remediation steps, and compliance mapping.
                      </p>
                      <button className="btn-gradient px-8 py-3 rounded-xl text-sm cursor-pointer">
                        Unlock for $29
                      </button>
                      <p className="text-[10px] text-text-tertiary mt-3">
                        One-time payment. Includes PDF export.
                      </p>
                    </div>
                  )}
                </div>
              ) : (
                <div className="bg-card border border-card-border rounded-xl p-8 text-center mb-6">
                  <p className="text-text-secondary text-sm">No findings detected</p>
                </div>
              )}

              {/* Check Details */}
              {scan.checks.length > 0 && (
                <div className="mb-8">
                  <h2 className="text-[10px] uppercase tracking-wider text-text-tertiary font-semibold mb-4">
                    Check Details ({scan.checks.length} modules)
                  </h2>
                  <div className="bg-card border border-card-border rounded-xl overflow-hidden">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="border-b border-card-border bg-bg-surface/50">
                          <th className="text-left px-4 py-2.5 text-text-tertiary font-medium uppercase tracking-wider text-[10px]">Check</th>
                          <th className="text-left px-4 py-2.5 text-text-tertiary font-medium uppercase tracking-wider text-[10px]">Category</th>
                          <th className="text-right px-4 py-2.5 text-text-tertiary font-medium uppercase tracking-wider text-[10px]">Duration</th>
                          <th className="text-right px-4 py-2.5 text-text-tertiary font-medium uppercase tracking-wider text-[10px]">Findings</th>
                          <th className="text-right px-4 py-2.5 text-text-tertiary font-medium uppercase tracking-wider text-[10px]">Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {scan.checks.map((check) => (
                          <tr key={check.name} className="border-b border-panel-border last:border-b-0 hover:bg-card-hover/30 transition-colors">
                            <td className="px-4 py-2.5 text-text">{check.name}</td>
                            <td className="px-4 py-2.5 text-text-secondary">{check.category}</td>
                            <td className="px-4 py-2.5 text-text-tertiary text-right font-mono tabular-nums">{formatDuration(check.durationMs)}</td>
                            <td className="px-4 py-2.5 text-right">
                              <span className={`font-mono tabular-nums ${check.findingsCount > 0 ? 'text-severity-high font-medium' : 'text-text-tertiary'}`}>
                                {check.findingsCount}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              <CheckStatusBadge status={check.status} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Footer */}
              <div className="text-center py-6 border-t border-panel-border">
                <p className="text-[10px] text-text-tertiary/60">
                  Generated by Aster v0.1.0 — Automated security analysis. Manual verification recommended.
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    completed: 'bg-accent/10 text-accent border-accent/15',
    running: 'bg-severity-medium/10 text-severity-medium border-severity-medium/15',
    pending: 'bg-text-secondary/10 text-text-secondary border-text-secondary/15',
    failed: 'bg-severity-critical/10 text-severity-critical border-severity-critical/15',
  }
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-medium border rounded-lg ${styles[status] || styles.pending}`}>
      {status === 'running' && (
        <span className="w-1.5 h-1.5 rounded-full bg-severity-medium animate-pulse" />
      )}
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </span>
  )
}

function CheckStatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    passed: 'text-accent bg-accent/10 border-accent/12',
    failed: 'text-severity-high bg-severity-high/10 border-severity-high/12',
    error: 'text-severity-critical bg-severity-critical/10 border-severity-critical/12',
    running: 'text-severity-medium bg-severity-medium/10 border-severity-medium/12',
    pending: 'text-text-tertiary bg-text-tertiary/5 border-text-tertiary/8',
  }
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded-md text-[10px] border ${styles[status] || 'text-text-secondary'}`}>
      {status}
    </span>
  )
}


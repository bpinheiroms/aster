export interface Finding {
  id: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
  category: string
  title: string
  description: string
  evidence: string
  remediation: string
  cwe_id: string
  locked?: boolean
}

export interface CheckResult {
  name: string
  category: string
  durationMs: number
  findingsCount: number
  status: 'pending' | 'running' | 'passed' | 'failed' | 'error'
  error?: string
}

export interface ScanEvent {
  id: string
  timestamp: string
  type: 'scan_start' | 'check_start' | 'check_complete' | 'finding' | 'info' | 'scan_complete' | 'error'
  message: string
  data?: Record<string, any>
}

export interface ScanResult {
  id: string
  url: string
  status: 'pending' | 'running' | 'completed' | 'failed'
  startedAt: string
  completedAt?: string
  durationMs?: number
  findings: Finding[]
  summary: {
    critical: number
    high: number
    medium: number
    low: number
    info: number
    total: number
  }
  checks: CheckResult[]
  events: ScanEvent[]
  error?: string
  locked?: boolean
  lockedCount?: number
  freeCount?: number
  progress?: {
    completed: number
    total: number
    currentCheck?: string
  }
}

export type ScanListItem = Pick<ScanResult, 'id' | 'url' | 'status' | 'startedAt' | 'completedAt' | 'durationMs' | 'summary'>

export interface CheckStatusItem {
  name: string
  category: string
  status: string
  findingsCount: number
}

export interface EventsResponse {
  events: ScanEvent[]
  progress?: { completed: number; total: number; currentCheck?: string }
  status: string
  checksStatus: CheckStatusItem[]
}

export async function startScan(url: string, options?: { email?: string; password?: string }): Promise<{ id: string; status: string }> {
  const isBrowserScan = options?.email && options?.password
  const endpoint = isBrowserScan ? '/api/scan/browser' : '/api/scan'
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url,
      ...(isBrowserScan ? { email: options.email, password: options.password } : {}),
    }),
  })
  if (!res.ok) {
    const err = await res.json()
    throw new Error(err.error || 'Failed to start scan')
  }
  return res.json()
}

export async function getScan(id: string, unlock = true): Promise<ScanResult> {
  const params = unlock ? '?unlock=true' : ''
  const res = await fetch(`/api/scan/${id}${params}`)
  if (!res.ok) {
    const err = await res.json()
    throw new Error(err.error || 'Failed to fetch scan')
  }
  return res.json()
}

export async function getScanEvents(id: string, afterId?: string): Promise<EventsResponse> {
  const params = afterId ? `?after=${afterId}` : ''
  const res = await fetch(`/api/scan/${id}/events${params}`)
  if (!res.ok) {
    throw new Error('Failed to fetch events')
  }
  return res.json()
}

export async function getScans(): Promise<ScanListItem[]> {
  const res = await fetch('/api/scans')
  if (!res.ok) {
    throw new Error('Failed to fetch scans')
  }
  return res.json()
}

export function getRiskScore(summary: ScanResult['summary']): { score: number; level: string; color: string } {
  const score = summary.critical * 25 + summary.high * 10 + summary.medium * 3 + summary.low * 1
  // Only show CRITICAL level if there are actual CRITICAL findings
  if (summary.critical > 0 && score >= 50) return { score, level: 'CRITICAL', color: 'text-severity-critical' }
  if (score >= 25) return { score, level: 'HIGH', color: 'text-severity-high' }
  if (score >= 10) return { score, level: 'MODERATE', color: 'text-severity-medium' }
  return { score, level: 'LOW', color: 'text-accent' }
}

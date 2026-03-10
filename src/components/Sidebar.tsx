import { useState, useEffect, type FormEvent } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { startScan, getScans, type ScanListItem } from '../lib/api'

function formatTime(iso: string) {
  return new Date(iso).toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
  })
}

function formatDate(iso: string) {
  return new Date(iso).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
  })
}

const statusDot: Record<string, string> = {
  completed: 'bg-accent',
  running: 'bg-severity-medium animate-pulse',
  pending: 'bg-text-secondary animate-pulse',
  failed: 'bg-severity-critical',
}

const STORAGE_KEY = 'aster:last-scan'

function loadLastScan() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    return JSON.parse(raw) as { url: string; email: string; password: string }
  } catch { return null }
}

function saveLastScan(url: string, email: string, password: string) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify({ url, email, password })) } catch {}
}

export default function Sidebar() {
  const navigate = useNavigate()
  const location = useLocation()
  const last = loadLastScan()
  const [collapsed, setCollapsed] = useState(false)
  const [scans, setScans] = useState<ScanListItem[]>([])
  const [showNewScan, setShowNewScan] = useState(false)
  const [url, setUrl] = useState(last?.url || '')
  const [email, setEmail] = useState(last?.email || '')
  const [password, setPassword] = useState(last?.password || '')
  const [showAuth, setShowAuth] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    getScans().then(setScans).catch(() => {})
    const interval = setInterval(() => {
      getScans().then(setScans).catch(() => {})
    }, 5000)
    return () => clearInterval(interval)
  }, [])

  const sites = [...new Set(scans.map((s) => {
    try { return new URL(s.url).hostname } catch { return s.url }
  }))]

  async function handleNewScan(e: FormEvent) {
    e.preventDefault()
    if (!url.trim()) return
    setLoading(true)
    setError('')
    try {
      const opts = showAuth && email && password ? { email, password } : undefined
      saveLastScan(url.trim(), email, password)
      const result = await startScan(url.trim(), opts)
      setShowNewScan(false)
      navigate(`/scans/${result.id}`)
      getScans().then(setScans).catch(() => {})
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed')
    } finally {
      setLoading(false)
    }
  }

  const currentScanId = location.pathname.startsWith('/scans/')
    ? location.pathname.split('/scans/')[1]
    : null

  if (collapsed) {
    return (
      <aside className="w-14 h-screen bg-card border-r border-card-border flex flex-col items-center shrink-0 transition-all duration-300">
        <button
          onClick={() => setCollapsed(false)}
          className="mt-4 mb-4 w-8 h-8 rounded-lg bg-accent-dim flex items-center justify-center cursor-pointer hover:bg-accent/20 transition-colors"
        >
          <span className="text-accent text-xs font-bold">A</span>
        </button>
        <button
          onClick={() => { setCollapsed(false); setShowNewScan(true) }}
          className="w-8 h-8 rounded-lg btn-gradient flex items-center justify-center cursor-pointer text-sm"
          title="New Scan"
        >
          +
        </button>
        <div className="flex-1" />
        <button
          onClick={() => navigate('/')}
          className="mb-4 w-8 h-8 rounded-lg text-text-tertiary hover:text-text-secondary hover:bg-card-hover flex items-center justify-center cursor-pointer transition-colors text-xs"
        >
          H
        </button>
      </aside>
    )
  }

  return (
    <aside className="w-56 h-screen bg-card border-r border-card-border flex flex-col shrink-0 transition-all duration-300">
      {/* Logo */}
      <div className="px-4 pt-4 pb-3 flex items-center gap-2.5">
        <button
          onClick={() => navigate('/')}
          className="flex items-center gap-2.5 cursor-pointer hover:opacity-80 transition-opacity"
        >
          <div className="w-7 h-7 rounded-lg bg-accent-dim border border-accent/15 flex items-center justify-center">
            <span className="text-accent text-xs font-bold">A</span>
          </div>
          <span className="text-text font-semibold text-sm tracking-tight">Aster</span>
        </button>
        <span className="text-[9px] text-text-tertiary ml-auto">v0.1</span>
        <button
          onClick={() => setCollapsed(true)}
          className="text-text-tertiary hover:text-text-secondary text-xs cursor-pointer transition-colors ml-1"
          title="Collapse sidebar"
        >
          &laquo;
        </button>
      </div>

      {/* New Scan Button */}
      <div className="px-3 mb-3">
        {showNewScan ? (
          <form onSubmit={handleNewScan} className="space-y-1.5 animate-fade-in">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://target.com"
              className="w-full bg-bg border border-card-border rounded-lg px-2.5 py-1.5 text-xs text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 focus:ring-1 focus:ring-accent/20 transition-all"
              autoFocus
              disabled={loading}
            />
            <button
              type="button"
              onClick={() => setShowAuth(!showAuth)}
              className="text-[10px] text-text-tertiary hover:text-text-secondary cursor-pointer transition-colors"
            >
              {showAuth ? '- Hide credentials' : '+ Credentials'}
            </button>
            {showAuth && (
              <div className="space-y-1.5 glass-subtle rounded-lg p-2 animate-fade-in">
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="email@example.com"
                  className="w-full bg-bg border border-card-border rounded-lg px-2.5 py-1.5 text-xs text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 transition-all"
                  disabled={loading}
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="password"
                  className="w-full bg-bg border border-card-border rounded-lg px-2.5 py-1.5 text-xs text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 transition-all"
                  disabled={loading}
                />
                <p className="text-[9px] text-text-tertiary">
                  Authenticated browser scan
                </p>
              </div>
            )}
            {error && <p className="text-severity-critical text-[10px]">{error}</p>}
            <div className="flex gap-1.5">
              <button
                type="submit"
                disabled={loading || !url.trim()}
                className="flex-1 btn-gradient px-3 py-1.5 rounded-lg text-xs disabled:opacity-40 cursor-pointer"
              >
                {loading ? 'Starting...' : showAuth && email ? 'Browser Scan' : 'Scan'}
              </button>
              <button
                type="button"
                onClick={() => { setShowNewScan(false); setUrl(''); setEmail(''); setPassword(''); setShowAuth(false); setError('') }}
                className="px-2 py-1.5 text-xs text-text-tertiary hover:text-text cursor-pointer transition-colors"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <button
            onClick={() => setShowNewScan(true)}
            className="w-full btn-gradient px-3 py-2.5 rounded-xl text-xs cursor-pointer flex items-center justify-center gap-1.5"
          >
            <svg width="12" height="12" viewBox="0 0 12 12" fill="none" className="opacity-80">
              <path d="M6 2v8M2 6h8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/>
            </svg>
            New Scan
          </button>
        )}
      </div>

      {/* Sites Section */}
      {sites.length > 0 && (
        <div className="px-3 mb-2">
          <h3 className="text-[9px] uppercase tracking-wider text-text-tertiary font-semibold px-1 mb-1.5 flex items-center gap-1.5">
            <svg width="10" height="10" viewBox="0 0 10 10" fill="none" className="opacity-50">
              <circle cx="5" cy="5" r="4" stroke="currentColor" strokeWidth="1"/>
              <path d="M1 5h8M5 1c1.2 1.2 1.8 2.8 1.8 4s-.6 2.8-1.8 4c-1.2-1.2-1.8-2.8-1.8-4s.6-2.8 1.8-4z" stroke="currentColor" strokeWidth="0.8"/>
            </svg>
            Sites
          </h3>
          <div className="space-y-px">
            {sites.slice(0, 8).map((site) => (
              <button
                key={site}
                onClick={() => {
                  const scan = scans.find((s) => {
                    try { return new URL(s.url).hostname === site } catch { return false }
                  })
                  if (scan) navigate(`/scans/${scan.id}`)
                }}
                className="w-full text-left px-2 py-1.5 rounded-lg text-[11px] text-text-secondary hover:text-text hover:bg-card-hover cursor-pointer transition-all truncate"
              >
                {site}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Scans Section */}
      <div className="flex-1 overflow-y-auto px-3">
        <h3 className="text-[9px] uppercase tracking-wider text-text-tertiary font-semibold px-1 mb-1.5 flex items-center gap-1.5">
          <svg width="10" height="10" viewBox="0 0 10 10" fill="none" className="opacity-50">
            <rect x="1" y="2" width="8" height="6" rx="1" stroke="currentColor" strokeWidth="1"/>
            <path d="M3 4.5h4M3 6h2.5" stroke="currentColor" strokeWidth="0.8" strokeLinecap="round"/>
          </svg>
          Scans
        </h3>
        <div className="space-y-px">
          {scans.map((scan) => {
            const isActive = scan.id === currentScanId
            let hostname: string
            try { hostname = new URL(scan.url).hostname } catch { hostname = scan.url }
            return (
              <button
                key={scan.id}
                onClick={() => navigate(`/scans/${scan.id}`)}
                className={`w-full text-left px-2.5 py-2 rounded-xl text-[11px] cursor-pointer transition-all ${
                  isActive
                    ? 'bg-accent-dim text-accent border border-accent/15'
                    : 'text-text-secondary hover:text-text hover:bg-card-hover border border-transparent'
                }`}
              >
                <div className="flex items-center gap-1.5">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${statusDot[scan.status] || statusDot.pending}`} />
                  <span className="truncate font-medium">{hostname}</span>
                </div>
                <div className="text-[10px] text-text-tertiary ml-3 mt-0.5 flex items-center gap-1.5">
                  <span>{formatDate(scan.startedAt)} {formatTime(scan.startedAt)}</span>
                  {scan.summary && scan.summary.total > 0 && (
                    <span className="text-text-secondary tabular-nums">{scan.summary.total}f</span>
                  )}
                </div>
              </button>
            )
          })}
        </div>
      </div>

      {/* Footer */}
      <div className="px-3 py-3 border-t border-panel-border">
        <button
          onClick={() => navigate('/')}
          className="w-full text-left px-2 py-1.5 rounded-lg text-[11px] text-text-secondary hover:text-text hover:bg-card-hover cursor-pointer transition-colors flex items-center gap-2"
        >
          <svg width="12" height="12" viewBox="0 0 12 12" fill="none" className="opacity-50">
            <path d="M2 6.5L6 3l4 3.5M3 5.8V9.5h2.2V7.5h1.6V9.5H9V5.8" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
          Home
        </button>
      </div>
    </aside>
  )
}

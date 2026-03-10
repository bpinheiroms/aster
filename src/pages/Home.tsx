import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { startScan } from '../lib/api'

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

export default function Home() {
  const navigate = useNavigate()
  const last = loadLastScan()
  const [url, setUrl] = useState(last?.url || '')
  const [email, setEmail] = useState(last?.email || '')
  const [password, setPassword] = useState(last?.password || '')
  const [showAuth, setShowAuth] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!url.trim()) return

    setLoading(true)
    setError('')

    try {
      const creds = showAuth && email && password ? { email, password } : undefined
      saveLastScan(url.trim(), email, password)
      const result = await startScan(url.trim(), creds)
      navigate(`/scans/${result.id}`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan')
      setLoading(false)
    }
  }

  return (
    <div className="flex items-center justify-center h-screen">
      <div className="max-w-lg w-full px-6">
        {/* Header */}
        <div className="text-center mb-10">
          <div className="w-14 h-14 rounded-2xl bg-accent-dim border border-accent/15 flex items-center justify-center mx-auto mb-5 shadow-lg shadow-accent/10">
            <span className="text-accent text-2xl font-bold">A</span>
          </div>
          <h1 className="text-2xl font-bold text-text tracking-tight">
            Aster
          </h1>
          <p className="text-text-tertiary text-sm mt-2">
            AI-Powered Security Analysis
          </p>
        </div>

        {/* Scan Input */}
        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="flex gap-2">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://target.com"
              className="flex-1 bg-bg-surface border border-card-border rounded-xl px-4 py-3.5 text-sm text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 focus:ring-2 focus:ring-accent/15 transition-all"
              disabled={loading}
            />
            <button
              type="submit"
              disabled={loading || !url.trim()}
              className="btn-gradient px-7 py-3.5 rounded-xl text-sm disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            >
              {loading ? (
                <span className="flex items-center gap-2">
                  <svg className="w-3.5 h-3.5 animate-ring-spin" viewBox="0 0 16 16" fill="none">
                    <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="2" strokeOpacity="0.3"/>
                    <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
                  </svg>
                  Starting...
                </span>
              ) : showAuth && email ? 'Browser Scan' : 'Scan'}
            </button>
          </div>

          {/* Credentials toggle */}
          <button
            type="button"
            onClick={() => setShowAuth(!showAuth)}
            className="text-xs text-text-tertiary hover:text-text-secondary cursor-pointer transition-colors"
          >
            {showAuth ? '- Hide credentials' : '+ Add credentials for authenticated scan'}
          </button>

          {showAuth && (
            <div className="space-y-2 glass rounded-xl p-4 animate-fade-in">
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="email@example.com"
                className="w-full bg-bg border border-card-border rounded-xl px-4 py-2.5 text-sm text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 focus:ring-2 focus:ring-accent/15 transition-all"
                disabled={loading}
              />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="password"
                className="w-full bg-bg border border-card-border rounded-xl px-4 py-2.5 text-sm text-text placeholder-text-tertiary focus:outline-none focus:border-accent/40 focus:ring-2 focus:ring-accent/15 transition-all"
                disabled={loading}
              />
              <p className="text-[10px] text-text-tertiary">
                The browser will log in with these credentials and explore authenticated pages.
              </p>
            </div>
          )}

          {error && (
            <p className="text-severity-critical text-xs animate-fade-in">{error}</p>
          )}
        </form>

        {/* Info */}
        <div className="mt-10 grid grid-cols-3 gap-3 text-center">
          <div className="glass-subtle rounded-xl p-4">
            <div className="text-lg font-bold text-text tabular-nums">51</div>
            <div className="text-[9px] text-text-tertiary uppercase tracking-wider mt-1">Security Checks</div>
          </div>
          <div className="glass-subtle rounded-xl p-4">
            <div className="text-lg font-bold text-text tabular-nums">7</div>
            <div className="text-[9px] text-text-tertiary uppercase tracking-wider mt-1">Categories</div>
          </div>
          <div className="glass-subtle rounded-xl p-4">
            <div className="text-lg font-bold text-accent">AI</div>
            <div className="text-[9px] text-text-tertiary uppercase tracking-wider mt-1">Powered</div>
          </div>
        </div>

        <p className="text-[10px] text-text-tertiary text-center mt-8">
          Select a scan from the sidebar or start a new one
        </p>
      </div>
    </div>
  )
}

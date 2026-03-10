import { useEffect, useState } from 'react'

export default function ScanProgress({ status }: { status: 'pending' | 'running' }) {
  const [dots, setDots] = useState(0)

  useEffect(() => {
    const interval = setInterval(() => {
      setDots((d) => (d + 1) % 4)
    }, 400)
    return () => clearInterval(interval)
  }, [])

  const dotStr = '.'.repeat(dots)

  return (
    <div className="flex flex-col items-center justify-center py-20 animate-fade-in">
      <div className="relative">
        <svg width="64" height="64" viewBox="0 0 64 64">
          <circle cx="32" cy="32" r="28" className="progress-ring-track" strokeWidth="3" />
          <circle
            cx="32" cy="32" r="28"
            className="progress-ring-fill animate-ring-spin"
            stroke="var(--color-accent)"
            strokeWidth="3"
            strokeDasharray="44 132"
          />
        </svg>
      </div>
      <p className="text-text mt-6 text-sm font-medium">
        {status === 'pending' ? 'Initializing scan' : 'Running security checks'}
        <span className="inline-block w-8 text-left">{dotStr}</span>
      </p>
      <p className="text-text-secondary text-xs mt-2">
        {status === 'pending'
          ? 'Preparing 51 security checks across 7 categories'
          : 'Scanning for vulnerabilities across 51 checks'}
      </p>
    </div>
  )
}

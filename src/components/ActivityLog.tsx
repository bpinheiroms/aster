import { useEffect, useRef, useState, useCallback } from 'react'
import type { ScanEvent } from '../lib/api'

const ROW_HEIGHT = 32
const OVERSCAN = 15

function formatTime(iso: string) {
  return new Date(iso).toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

const typeStyles: Record<ScanEvent['type'], { icon: string; bg: string; text: string }> = {
  scan_start: { icon: '+', bg: 'bg-accent/10', text: 'text-accent' },
  check_start: { icon: '>', bg: 'bg-severity-medium/10', text: 'text-severity-medium' },
  check_complete: { icon: '+', bg: 'bg-accent/10', text: 'text-accent' },
  finding: { icon: '!', bg: 'bg-severity-high/10', text: 'text-severity-high' },
  info: { icon: 'i', bg: 'bg-text-secondary/5', text: 'text-text-secondary' },
  scan_complete: { icon: '+', bg: 'bg-accent/15', text: 'text-accent' },
  error: { icon: 'x', bg: 'bg-severity-critical/10', text: 'text-severity-critical' },
}

function MessageContent({ message, type }: { message: string; type: string }) {
  const parts: { text: string; kind: 'text' | 'tag' | 'method' | 'url' | 'status' }[] = []

  const regex = /(\[[\w\s&]+\])|((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b)|(https?:\/\/[^\s]+)|(\b[1-5]\d{2}\b)/g
  let lastIndex = 0
  let match: RegExpExecArray | null

  while ((match = regex.exec(message)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ text: message.slice(lastIndex, match.index), kind: 'text' })
    }
    if (match[1]) parts.push({ text: match[1], kind: 'tag' })
    else if (match[2]) parts.push({ text: match[2], kind: 'method' })
    else if (match[3]) parts.push({ text: match[3], kind: 'url' })
    else if (match[4]) parts.push({ text: match[4], kind: 'status' })
    lastIndex = regex.lastIndex
  }
  if (lastIndex < message.length) {
    parts.push({ text: message.slice(lastIndex), kind: 'text' })
  }

  if (parts.length === 0) {
    parts.push({ text: message, kind: 'text' })
  }

  const baseTextColor = type === 'finding' ? 'text-severity-high' :
    type === 'error' ? 'text-severity-critical' :
    type === 'scan_complete' ? 'text-accent' :
    'text-text/80'

  // Check if it's an AI suggestion
  const isAI = message.toLowerCase().includes('ai ') || message.toLowerCase().includes('analyzing')

  return (
    <span className={`leading-relaxed ${isAI ? 'relative' : ''}`}>
      {isAI && (
        <span className="absolute -inset-x-2 -inset-y-0.5 glass-subtle rounded-md -z-10" />
      )}
      {parts.map((part, i) => {
        if (part.kind === 'tag') {
          const tag = part.text.replace(/[\[\]]/g, '').trim().toUpperCase()
          const isError = tag.includes('ERROR') || tag.includes('FAIL')
          const isNet = tag.includes('NET') || tag.includes('HTTP')
          const isAuth = tag.includes('AUTH')
          const tagColor = isError ? 'bg-severity-critical/12 text-severity-critical border-severity-critical/15' :
            isNet ? 'bg-severity-low/10 text-severity-low border-severity-low/15' :
            isAuth ? 'bg-severity-medium/10 text-severity-medium border-severity-medium/15' :
            'bg-text-secondary/8 text-text-secondary border-text-secondary/10'
          return (
            <span key={i} className={`inline-flex items-center px-1.5 py-0.5 rounded-md text-[9px] font-medium font-mono border mr-1 ${tagColor}`}>
              {tag}
            </span>
          )
        }
        if (part.kind === 'method') {
          const method = part.text
          const methodColor = method === 'GET' ? 'bg-[#dbeafe]/10 text-[#93c5fd] border-[#93c5fd]/15' :
            method === 'POST' ? 'bg-[#d1fae5]/10 text-[#6ee7b7] border-[#6ee7b7]/15' :
            method === 'PUT' ? 'bg-[#fef3c7]/10 text-[#fcd34d] border-[#fcd34d]/15' :
            method === 'DELETE' ? 'bg-[#fecdd3]/10 text-[#fda4af] border-[#fda4af]/15' :
            'bg-text-secondary/8 text-text-secondary border-text-secondary/10'
          return (
            <span key={i} className={`inline-flex items-center px-1.5 py-0.5 rounded-md text-[9px] font-bold font-mono border mr-1 ${methodColor}`}>
              {method}
            </span>
          )
        }
        if (part.kind === 'url') {
          return (
            <span key={i} className="font-mono text-text-tertiary text-[10px]">
              {part.text}
            </span>
          )
        }
        if (part.kind === 'status') {
          const code = parseInt(part.text)
          const statusColor = code >= 500 ? 'text-severity-critical' :
            code >= 400 ? 'text-severity-high' :
            code >= 300 ? 'text-severity-medium' :
            code >= 200 ? 'text-accent' : 'text-text-secondary'
          return (
            <span key={i} className={`font-mono font-medium ${statusColor}`}>
              {part.text}
            </span>
          )
        }
        return <span key={i} className={baseTextColor}>{part.text}</span>
      })}
    </span>
  )
}

export default function ActivityLog({ events }: { events: ScanEvent[] }) {
  const containerRef = useRef<HTMLDivElement>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [containerHeight, setContainerHeight] = useState(0)
  const [autoScroll, setAutoScroll] = useState(true)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const obs = new ResizeObserver((entries) => {
      setContainerHeight(entries[0].contentRect.height)
    })
    obs.observe(el)
    return () => obs.disconnect()
  }, [])

  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight
    }
  }, [events.length, autoScroll])

  const handleScroll = useCallback(() => {
    const el = containerRef.current
    if (!el) return
    setScrollTop(el.scrollTop)
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 60
    setAutoScroll(nearBottom)
  }, [])

  const totalHeight = events.length * ROW_HEIGHT
  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN)
  const endIndex = Math.min(events.length, Math.ceil((scrollTop + containerHeight) / ROW_HEIGHT) + OVERSCAN)
  const visibleEvents = events.slice(startIndex, endIndex)

  return (
    <div className="bg-card border border-card-border rounded-xl flex flex-col h-full overflow-hidden">
      <div className="px-4 py-2.5 border-b border-card-border flex items-center justify-between shrink-0">
        <h3 className="text-xs font-semibold text-text flex items-center gap-2">
          <svg width="12" height="12" viewBox="0 0 12 12" fill="none" className="text-text-tertiary">
            <rect x="1" y="2" width="10" height="8" rx="1.5" stroke="currentColor" strokeWidth="1"/>
            <path d="M3 5h6M3 7h4" stroke="currentColor" strokeWidth="0.8" strokeLinecap="round"/>
          </svg>
          Activity Log
        </h3>
        <span className="text-[10px] text-text-tertiary tabular-nums font-mono">
          {events.length} events
        </span>
      </div>
      <div
        ref={containerRef}
        className="flex-1 overflow-y-auto min-h-0 relative"
        onScroll={handleScroll}
      >
        {events.length === 0 ? (
          <div className="text-xs text-text-tertiary text-center py-8">
            Waiting for events...
          </div>
        ) : (
          <div style={{ height: totalHeight, position: 'relative' }}>
            {visibleEvents.map((event, i) => {
              const style = typeStyles[event.type] || typeStyles.info
              const index = startIndex + i
              return (
                <div
                  key={event.id}
                  style={{
                    position: 'absolute',
                    top: index * ROW_HEIGHT,
                    left: 0,
                    right: 0,
                    height: ROW_HEIGHT,
                  }}
                  className="log-entry flex items-start gap-2.5 px-3 py-1.5 border-b border-panel-border hover:bg-card-hover/30 transition-colors"
                >
                  <span className={`${style.bg} ${style.text} text-[9px] font-bold shrink-0 w-4.5 h-4.5 rounded-md flex items-center justify-center mt-0.5 font-mono`}>
                    {style.icon}
                  </span>
                  <div className="min-w-0 flex-1 flex items-baseline gap-2">
                    <span className="text-[10px] text-text-tertiary shrink-0 tabular-nums font-mono">
                      {formatTime(event.timestamp)}
                    </span>
                    <span className="text-[11px] min-w-0 truncate">
                      <MessageContent message={event.message} type={event.type} />
                    </span>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
      {!autoScroll && events.length > 0 && (
        <button
          onClick={() => {
            setAutoScroll(true)
            containerRef.current?.scrollTo({ top: containerRef.current.scrollHeight, behavior: 'smooth' })
          }}
          className="absolute bottom-3 right-3 glass text-accent text-[10px] px-3 py-1.5 rounded-lg hover:bg-accent/15 cursor-pointer transition-colors shadow-lg"
        >
          Scroll to bottom
        </button>
      )}
    </div>
  )
}

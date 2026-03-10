type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'

const severityStyles: Record<Severity, string> = {
  CRITICAL: 'bg-severity-critical/12 text-severity-critical border-severity-critical/20',
  HIGH: 'bg-severity-high/12 text-severity-high border-severity-high/20',
  MEDIUM: 'bg-severity-medium/12 text-severity-medium border-severity-medium/20',
  LOW: 'bg-severity-low/12 text-severity-low border-severity-low/20',
  INFO: 'bg-severity-info/12 text-severity-info border-severity-info/20',
}

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block px-2 py-0.5 text-[10px] font-semibold border rounded-lg tracking-wide ${severityStyles[severity]}`}
    >
      {severity}
    </span>
  )
}

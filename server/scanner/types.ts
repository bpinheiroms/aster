export interface Finding {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  cwe_id: string;
}

export interface ScanEvent {
  id: string;
  timestamp: string;
  type: "scan_start" | "check_start" | "check_complete" | "finding" | "info" | "scan_complete" | "error";
  message: string;
  data?: Record<string, any>;
}

export interface ScanResult {
  id: string;
  url: string;
  status: "pending" | "running" | "completed" | "failed";
  startedAt: string;
  completedAt?: string;
  durationMs?: number;
  findings: Finding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  checks: CheckResult[];
  events: ScanEvent[];
  error?: string;
  progress?: {
    completed: number;
    total: number;
    currentCheck?: string;
  };
}

export interface CheckResult {
  name: string;
  category: string;
  durationMs: number;
  findingsCount: number;
  status: "pending" | "running" | "passed" | "failed" | "error";
  error?: string;
}

export type CheckFunction = (url: string) => Promise<Finding[]>;

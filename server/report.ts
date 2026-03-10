import type { ScanResult, Finding } from "./scanner/types";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function computeRiskScore(scan: ScanResult): {
  score: number;
  level: string;
  color: string;
} {
  const score =
    scan.summary.critical * 40 +
    scan.summary.high * 20 +
    scan.summary.medium * 5 +
    scan.summary.low * 1;

  let level: string;
  let color: string;
  if (score === 0) {
    level = "EXCELLENT";
    color = "#22c55e";
  } else if (score <= 10) {
    level = "LOW";
    color = "#2563eb";
  } else if (score <= 30) {
    level = "MODERATE";
    color = "#ca8a04";
  } else if (score <= 60) {
    level = "HIGH";
    color = "#ea580c";
  } else {
    level = "CRITICAL";
    color = "#dc2626";
  }

  return { score, level, color };
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

function severityOrder(severity: string): number {
  const order: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4,
  };
  return order[severity] ?? 5;
}

function severityColor(severity: string): string {
  const colors: Record<string, string> = {
    CRITICAL: "#dc2626",
    HIGH: "#ea580c",
    MEDIUM: "#ca8a04",
    LOW: "#2563eb",
    INFO: "#6b7280",
  };
  return colors[severity] ?? "#6b7280";
}

function generateExecutiveSummary(scan: ScanResult): string {
  const { summary } = scan;
  const risk = computeRiskScore(scan);

  let posture: string;
  if (risk.level === "EXCELLENT") {
    posture = `The target application at <strong>${escapeHtml(scan.url)}</strong> demonstrates a strong security posture. No significant vulnerabilities were identified during automated testing. Continued monitoring and periodic manual assessments are recommended to maintain this status.`;
  } else if (risk.level === "LOW") {
    posture = `The target application at <strong>${escapeHtml(scan.url)}</strong> shows a generally acceptable security posture with minor issues identified. The findings are low-severity and pose minimal immediate risk, but should be addressed as part of ongoing security hygiene.`;
  } else if (risk.level === "MODERATE") {
    posture = `The target application at <strong>${escapeHtml(scan.url)}</strong> has a moderate security posture with several findings that warrant attention. While no critical vulnerabilities were found, the combination of medium-severity issues could increase the attack surface if left unaddressed.`;
  } else if (risk.level === "HIGH") {
    posture = `The target application at <strong>${escapeHtml(scan.url)}</strong> presents significant security concerns. High-severity vulnerabilities were identified that could be exploited by attackers to compromise data integrity or availability. Prompt remediation is strongly recommended.`;
  } else {
    posture = `The target application at <strong>${escapeHtml(scan.url)}</strong> has critical security vulnerabilities that require immediate attention. These findings represent serious risks including potential data breaches, unauthorized access, or system compromise. Emergency remediation is recommended.`;
  }

  // Top 3 priority remediations
  const sortedFindings = [...scan.findings].sort(
    (a, b) => severityOrder(a.severity) - severityOrder(b.severity)
  );
  const topRemediations = sortedFindings
    .slice(0, 3)
    .map(
      (f) =>
        `<li><strong>${escapeHtml(f.title)}</strong> <span class="severity-badge" style="background:${severityColor(f.severity)}">${f.severity}</span> &mdash; ${escapeHtml(f.remediation)}</li>`
    )
    .join("\n");

  // Severity bar chart
  const maxCount = Math.max(summary.critical, summary.high, summary.medium, summary.low, summary.info, 1);
  const barRow = (label: string, count: number, color: string) => {
    const pct = Math.max((count / maxCount) * 100, count > 0 ? 8 : 0);
    return `
      <div class="bar-row">
        <span class="bar-label">${label}</span>
        <div class="bar-track">
          <div class="bar-fill" style="width:${pct}%;background:${color}"></div>
        </div>
        <span class="bar-count">${count}</span>
      </div>`;
  };

  return `
    <section class="section">
      <h2>Executive Summary</h2>
      <div class="summary-grid">
        <div class="summary-left">
          <p class="posture">${posture}</p>
          ${sortedFindings.length > 0 ? `<h3>Top Priority Remediations</h3><ol class="priority-list">${topRemediations}</ol>` : ""}
        </div>
        <div class="summary-right">
          <h3>Severity Breakdown</h3>
          <div class="bar-chart">
            ${barRow("Critical", summary.critical, "#dc2626")}
            ${barRow("High", summary.high, "#ea580c")}
            ${barRow("Medium", summary.medium, "#ca8a04")}
            ${barRow("Low", summary.low, "#2563eb")}
            ${barRow("Info", summary.info, "#6b7280")}
          </div>
          <p class="total-findings">Total: <strong>${summary.total}</strong> findings</p>
        </div>
      </div>
    </section>`;
}

function generateSeverityCards(scan: ScanResult): string {
  const { summary } = scan;
  const cards = [
    { label: "Critical", count: summary.critical, color: "#dc2626" },
    { label: "High", count: summary.high, color: "#ea580c" },
    { label: "Medium", count: summary.medium, color: "#ca8a04" },
    { label: "Low", count: summary.low, color: "#2563eb" },
    { label: "Info", count: summary.info, color: "#6b7280" },
  ];

  const cardHtml = cards
    .map(
      (card) => `
      <div class="severity-card" style="border-top:4px solid ${card.color}">
        <div class="card-count" style="color:${card.color}">${card.count}</div>
        <div class="card-label">${card.label}</div>
      </div>`
    )
    .join("\n");

  return `
    <section class="section">
      <div class="severity-cards">${cardHtml}</div>
    </section>`;
}

function generateFindingsTable(findings: Finding[]): string {
  if (findings.length === 0) {
    return `
      <section class="section">
        <h2>Findings</h2>
        <p class="no-findings">No security findings were identified during this scan.</p>
      </section>`;
  }

  const sorted = [...findings].sort(
    (a, b) => severityOrder(a.severity) - severityOrder(b.severity)
  );

  // Group by severity
  const groups: Record<string, Finding[]> = {};
  for (const f of sorted) {
    if (!groups[f.severity]) groups[f.severity] = [];
    groups[f.severity].push(f);
  }

  let html = `<section class="section"><h2>Findings</h2>`;

  for (const [severity, groupFindings] of Object.entries(groups)) {
    html += `<h3 class="severity-group-title"><span class="severity-badge" style="background:${severityColor(severity)}">${severity}</span> ${groupFindings.length} finding${groupFindings.length !== 1 ? "s" : ""}</h3>`;

    for (let i = 0; i < groupFindings.length; i++) {
      const f = groupFindings[i];
      const rowClass = i % 2 === 0 ? "finding-row" : "finding-row finding-row-alt";
      html += `
        <div class="${rowClass}">
          <div class="finding-header">
            <span class="severity-badge" style="background:${severityColor(f.severity)}">${f.severity}</span>
            <span class="finding-title">${escapeHtml(f.title)}</span>
          </div>
          <div class="finding-meta">
            <span><strong>Category:</strong> ${escapeHtml(f.category)}</span>
            <span><strong>CWE:</strong> ${escapeHtml(f.cwe_id)}</span>
          </div>
          <p class="finding-description">${escapeHtml(f.description)}</p>
          ${f.evidence ? `<div class="finding-evidence"><strong>Evidence:</strong><pre><code>${escapeHtml(f.evidence)}</code></pre></div>` : ""}
          <div class="finding-remediation"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
        </div>`;
    }
  }

  html += `</section>`;
  return html;
}

function generateChecksTable(scan: ScanResult): string {
  if (scan.checks.length === 0) return "";

  const rows = scan.checks
    .map(
      (check, i) => `
      <tr class="${i % 2 === 0 ? "" : "alt-row"}">
        <td>
          <span class="check-status ${check.status === "passed" ? "status-passed" : check.status === "error" ? "status-error" : "status-failed"}">
            ${check.status === "passed" ? "&#10003;" : "&#10007;"}
          </span>
          ${escapeHtml(check.name)}
        </td>
        <td>${check.durationMs}ms</td>
        <td>${check.findingsCount > 0 ? `<span style="color:#ca8a04">${check.findingsCount}</span>` : `<span style="color:#22c55e">0</span>`}</td>
        <td><span class="check-status-label ${check.status === "passed" ? "status-passed" : "status-failed"}">${check.status}</span></td>
        ${check.error ? `</tr><tr><td colspan="4" class="check-error">${escapeHtml(check.error)}</td>` : ""}
      </tr>`
    )
    .join("\n");

  return `
    <section class="section">
      <h2>Check Results</h2>
      <table class="checks-table">
        <thead>
          <tr>
            <th>Check Module</th>
            <th>Duration</th>
            <th>Findings</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </section>`;
}

export function generateReport(scan: ScanResult): string {
  const risk = computeRiskScore(scan);
  const scanDate = new Date(scan.startedAt).toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
  });
  const scanTime = new Date(scan.startedAt).toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  const generatedAt = new Date().toISOString();

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Aster Security Report - ${escapeHtml(scan.url)}</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    font-family: 'JetBrains Mono', monospace;
    background: #0a0a0a;
    color: #e5e5e5;
    line-height: 1.6;
    font-size: 14px;
  }

  .container {
    max-width: 1100px;
    margin: 0 auto;
    padding: 40px 24px;
  }

  /* Header */
  .header {
    background: #1a1a1a;
    border: 1px solid #2a2a2a;
    border-radius: 12px;
    padding: 32px;
    margin-bottom: 24px;
  }

  .header-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 24px;
  }

  .logo {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .logo-icon {
    width: 48px;
    height: 48px;
    background: linear-gradient(135deg, #3b82f6, #8b5cf6);
    border-radius: 12px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 24px;
    font-weight: 700;
    color: #fff;
  }

  .logo-text h1 {
    font-size: 22px;
    font-weight: 700;
    color: #fff;
    line-height: 1.2;
  }

  .logo-text span {
    font-size: 12px;
    color: #6b7280;
  }

  .risk-badge {
    padding: 8px 20px;
    border-radius: 8px;
    font-size: 14px;
    font-weight: 700;
    color: #fff;
    text-transform: uppercase;
    letter-spacing: 1px;
  }

  .header-details {
    display: flex;
    gap: 32px;
    margin-top: 20px;
    flex-wrap: wrap;
  }

  .header-detail {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .header-detail-label {
    font-size: 11px;
    color: #6b7280;
    text-transform: uppercase;
    letter-spacing: 1px;
  }

  .header-detail-value {
    font-size: 14px;
    color: #e5e5e5;
    word-break: break-all;
  }

  /* Sections */
  .section {
    background: #1a1a1a;
    border: 1px solid #2a2a2a;
    border-radius: 12px;
    padding: 28px 32px;
    margin-bottom: 24px;
  }

  .section h2 {
    font-size: 18px;
    font-weight: 700;
    color: #fff;
    margin-bottom: 20px;
    padding-bottom: 12px;
    border-bottom: 1px solid #2a2a2a;
  }

  .section h3 {
    font-size: 14px;
    font-weight: 700;
    color: #d4d4d4;
    margin-bottom: 12px;
    margin-top: 16px;
  }

  /* Summary grid */
  .summary-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 32px;
  }

  .posture {
    color: #a3a3a3;
    line-height: 1.7;
    margin-bottom: 16px;
  }

  .posture strong {
    color: #e5e5e5;
  }

  .priority-list {
    padding-left: 20px;
    color: #a3a3a3;
  }

  .priority-list li {
    margin-bottom: 8px;
    line-height: 1.5;
  }

  .priority-list strong {
    color: #e5e5e5;
  }

  /* Bar chart */
  .bar-chart {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bar-row {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .bar-label {
    width: 70px;
    font-size: 12px;
    color: #a3a3a3;
    text-align: right;
  }

  .bar-track {
    flex: 1;
    height: 20px;
    background: #0a0a0a;
    border-radius: 4px;
    overflow: hidden;
  }

  .bar-fill {
    height: 100%;
    border-radius: 4px;
    transition: width 0.3s;
  }

  .bar-count {
    width: 30px;
    font-size: 13px;
    font-weight: 700;
    color: #e5e5e5;
  }

  .total-findings {
    margin-top: 16px;
    text-align: right;
    font-size: 13px;
    color: #a3a3a3;
  }

  /* Severity cards */
  .severity-cards {
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
  }

  .severity-card {
    flex: 1;
    min-width: 120px;
    background: #0a0a0a;
    border: 1px solid #2a2a2a;
    border-radius: 8px;
    padding: 20px;
    text-align: center;
  }

  .card-count {
    font-size: 36px;
    font-weight: 700;
    line-height: 1;
  }

  .card-label {
    font-size: 12px;
    color: #6b7280;
    margin-top: 8px;
    text-transform: uppercase;
    letter-spacing: 1px;
  }

  /* Severity badge */
  .severity-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 700;
    color: #fff;
    letter-spacing: 0.5px;
    vertical-align: middle;
  }

  /* Findings */
  .severity-group-title {
    font-size: 15px !important;
    margin-top: 24px !important;
    margin-bottom: 16px !important;
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .finding-row {
    background: #111;
    border: 1px solid #2a2a2a;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 12px;
  }

  .finding-row-alt {
    background: #151515;
  }

  .finding-header {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 10px;
  }

  .finding-title {
    font-size: 15px;
    font-weight: 700;
    color: #fff;
  }

  .finding-meta {
    display: flex;
    gap: 20px;
    font-size: 12px;
    color: #6b7280;
    margin-bottom: 10px;
  }

  .finding-meta strong {
    color: #a3a3a3;
  }

  .finding-description {
    color: #a3a3a3;
    margin-bottom: 12px;
    line-height: 1.6;
  }

  .finding-evidence {
    margin-bottom: 12px;
  }

  .finding-evidence strong {
    color: #a3a3a3;
    font-size: 12px;
    display: block;
    margin-bottom: 6px;
  }

  .finding-evidence pre {
    background: #0a0a0a;
    border: 1px solid #2a2a2a;
    border-radius: 6px;
    padding: 12px 16px;
    overflow-x: auto;
    font-size: 12px;
    line-height: 1.5;
    color: #d4d4d4;
  }

  .finding-evidence code {
    font-family: 'JetBrains Mono', monospace;
  }

  .finding-remediation {
    font-size: 13px;
    color: #22c55e;
    line-height: 1.6;
  }

  .finding-remediation strong {
    color: #16a34a;
  }

  .no-findings {
    color: #22c55e;
    font-size: 15px;
    text-align: center;
    padding: 40px;
  }

  /* Checks table */
  .checks-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }

  .checks-table th {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 2px solid #2a2a2a;
    color: #a3a3a3;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1px;
  }

  .checks-table td {
    padding: 10px 12px;
    border-bottom: 1px solid #1f1f1f;
    color: #d4d4d4;
  }

  .checks-table .alt-row td {
    background: #151515;
  }

  .check-status {
    font-weight: 700;
    margin-right: 6px;
  }

  .status-passed { color: #22c55e; }
  .status-failed { color: #dc2626; }
  .status-error { color: #dc2626; }

  .check-status-label {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
  }

  .check-error {
    color: #dc2626;
    font-size: 12px;
    padding-left: 32px !important;
  }

  /* Footer */
  .footer {
    background: #1a1a1a;
    border: 1px solid #2a2a2a;
    border-radius: 12px;
    padding: 24px 32px;
    text-align: center;
    color: #6b7280;
    font-size: 12px;
    line-height: 1.8;
  }

  .footer strong {
    color: #a3a3a3;
  }

  .footer .disclaimer {
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid #2a2a2a;
    font-style: italic;
    color: #525252;
  }

  /* Responsive */
  @media (max-width: 768px) {
    .summary-grid {
      grid-template-columns: 1fr;
    }
    .severity-cards {
      flex-direction: column;
    }
    .header-top {
      flex-direction: column;
    }
    .container {
      padding: 16px;
    }
  }

  /* Print styles */
  @media print {
    body {
      background: #fff;
      color: #111;
      font-size: 11px;
    }

    .container {
      padding: 0;
      max-width: 100%;
    }

    .header, .section, .footer {
      background: #fff;
      border: 1px solid #ddd;
      break-inside: avoid;
    }

    .severity-card {
      background: #f9f9f9;
      border: 1px solid #ddd;
    }

    .finding-row, .finding-row-alt {
      background: #f9f9f9;
      border: 1px solid #ddd;
    }

    .finding-evidence pre {
      background: #f5f5f5;
      border: 1px solid #ddd;
    }

    .bar-track {
      background: #eee;
    }

    .posture, .finding-description {
      color: #333;
    }

    .finding-title, .card-count, .logo-text h1 {
      color: #111;
    }

    .checks-table .alt-row td {
      background: #f5f5f5;
    }

    .risk-badge {
      print-color-adjust: exact;
      -webkit-print-color-adjust: exact;
    }

    .severity-badge {
      print-color-adjust: exact;
      -webkit-print-color-adjust: exact;
    }

    .bar-fill {
      print-color-adjust: exact;
      -webkit-print-color-adjust: exact;
    }

    .severity-card {
      print-color-adjust: exact;
      -webkit-print-color-adjust: exact;
    }
  }
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div class="header">
    <div class="header-top">
      <div class="logo">
        <div class="logo-icon">P</div>
        <div class="logo-text">
          <h1>Aster Security Report</h1>
          <span>Automated Penetration Testing</span>
        </div>
      </div>
      <div class="risk-badge" style="background:${risk.color}">
        Risk: ${risk.level} (${risk.score})
      </div>
    </div>
    <div class="header-details">
      <div class="header-detail">
        <span class="header-detail-label">Target</span>
        <span class="header-detail-value">${escapeHtml(scan.url)}</span>
      </div>
      <div class="header-detail">
        <span class="header-detail-label">Scan Date</span>
        <span class="header-detail-value">${scanDate} at ${scanTime}</span>
      </div>
      <div class="header-detail">
        <span class="header-detail-label">Duration</span>
        <span class="header-detail-value">${scan.durationMs ? formatDuration(scan.durationMs) : "N/A"}</span>
      </div>
      <div class="header-detail">
        <span class="header-detail-label">Total Findings</span>
        <span class="header-detail-value">${scan.summary.total}</span>
      </div>
    </div>
  </div>

  <!-- Executive Summary -->
  ${generateExecutiveSummary(scan)}

  <!-- Severity Cards -->
  ${generateSeverityCards(scan)}

  <!-- Findings -->
  ${generateFindingsTable(scan.findings)}

  <!-- Check Results -->
  ${generateChecksTable(scan)}

  <!-- Footer -->
  <div class="footer">
    <strong>Generated by Aster v0.1.0</strong><br>
    Report generated at ${generatedAt}
    <div class="disclaimer">
      This report was generated by automated security testing tools. Manual verification is recommended.
    </div>
  </div>

</div>
</body>
</html>`;
}

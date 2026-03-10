import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

interface VulnRule {
  tech: string;
  versionPattern: RegExp;
  isVulnerable: (major: number, minor: number, patch: number) => boolean;
  cve: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  description: string;
}

const VULN_RULES: VulnRule[] = [
  {
    tech: "Apache",
    versionPattern: /Apache\/(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min, pat) =>
      maj === 2 && (min < 4 || (min === 4 && pat >= 49 && pat <= 50)),
    cve: "CVE-2021-41773",
    severity: "CRITICAL",
    description:
      "Apache HTTP Server 2.4.49-2.4.50 has a path traversal and remote code execution vulnerability. An attacker can map URLs to files outside the expected document root.",
  },
  {
    tech: "Apache",
    versionPattern: /Apache\/(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min, pat) =>
      maj === 2 && min === 4 && pat < 52,
    cve: "CVE-2021-44790",
    severity: "CRITICAL",
    description:
      "Apache HTTP Server before 2.4.52 has a buffer overflow in mod_lua multipart parser, which could allow remote code execution.",
  },
  {
    tech: "nginx",
    versionPattern: /nginx\/(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min, pat) =>
      maj === 1 && (min < 20 || (min === 20 && pat < 2)),
    cve: "CVE-2021-23017",
    severity: "HIGH",
    description:
      "nginx before 1.20.2 has known vulnerabilities including a DNS resolver vulnerability that could allow remote code execution.",
  },
  {
    tech: "PHP",
    versionPattern: /PHP\/(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj) => maj < 8 || (maj === 8 && false),
    cve: "Multiple CVEs",
    severity: "HIGH",
    description:
      "PHP versions before 8.1 have reached end of life or have known security vulnerabilities. Running outdated PHP exposes the application to multiple attack vectors.",
  },
  {
    tech: "Express",
    versionPattern: /Express\/(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min, pat) =>
      maj < 4 || (maj === 4 && (min < 17 || (min === 17 && pat < 3))),
    cve: "CVE-2022-24999",
    severity: "HIGH",
    description:
      "Express.js before 4.17.3 is vulnerable to prototype pollution via qs library, which can lead to denial of service or other attacks.",
  },
];

interface VersionDetection {
  tech: string;
  version: string;
  major: number;
  minor: number;
  patch: number;
  source: string;
}

function parseVersion(
  versionStr: string
): { major: number; minor: number; patch: number } | null {
  const match = versionStr.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return null;
  return {
    major: parseInt(match[1], 10),
    minor: parseInt(match[2], 10),
    patch: parseInt(match[3] || "0", 10),
  };
}

// Additional version checks from HTML content
interface HtmlVersionRule {
  tech: string;
  pattern: RegExp;
  isVulnerable: (major: number, minor: number, patch: number) => boolean;
  cve: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  description: string;
}

const HTML_VERSION_RULES: HtmlVersionRule[] = [
  {
    tech: "jQuery",
    pattern: /jquery[\/\s-]v?(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min) =>
      maj < 3 || (maj === 3 && min < 5),
    cve: "CVE-2020-11022",
    severity: "MEDIUM",
    description:
      "jQuery before 3.5.0 is vulnerable to cross-site scripting (XSS) via the html() function when passing untrusted HTML.",
  },
  {
    tech: "jQuery",
    pattern: /jquery\.min\.js\?v=(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min) =>
      maj < 3 || (maj === 3 && min < 5),
    cve: "CVE-2020-11022",
    severity: "MEDIUM",
    description:
      "jQuery before 3.5.0 is vulnerable to cross-site scripting (XSS) via the html() function when passing untrusted HTML.",
  },
  {
    tech: "Angular",
    pattern: /angular[\/\s.-]v?(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min) =>
      maj === 1 && min < 6 || (maj === 1 && min === 6 && false),
    cve: "CVE-2019-10768",
    severity: "HIGH",
    description:
      "AngularJS before 1.6.9 is vulnerable to prototype pollution which can lead to remote code execution.",
  },
  {
    tech: "WordPress",
    pattern: /WordPress\s+(\d+)\.(\d+)(?:\.(\d+))?/i,
    isVulnerable: (maj) => maj < 6,
    cve: "Multiple CVEs",
    severity: "HIGH",
    description:
      "WordPress before 6.0 has multiple known security vulnerabilities including XSS, SQL injection, and privilege escalation.",
  },
  {
    tech: "lodash",
    pattern: /lodash[\/\s.-]v?(\d+)\.(\d+)\.(\d+)/i,
    isVulnerable: (maj, min, pat) =>
      maj < 4 || (maj === 4 && (min < 17 || (min === 17 && pat < 21))),
    cve: "CVE-2021-23337",
    severity: "HIGH",
    description:
      "lodash before 4.17.21 is vulnerable to prototype pollution and command injection via the template function.",
  },
];

export async function checkVersionVulns(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedCves = new Set<string>();

  let html = "";
  let resp: Response;
  try {
    resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const detections: VersionDetection[] = [];

  // Detect from response headers
  const serverHeader = resp.headers.get("server") || "";
  const poweredByHeader = resp.headers.get("x-powered-by") || "";

  for (const header of [serverHeader, poweredByHeader]) {
    if (!header) continue;
    for (const rule of VULN_RULES) {
      const match = header.match(rule.versionPattern);
      if (match) {
        detections.push({
          tech: rule.tech,
          version: `${match[1]}.${match[2]}.${match[3] || "0"}`,
          major: parseInt(match[1], 10),
          minor: parseInt(match[2], 10),
          patch: parseInt(match[3] || "0", 10),
          source: `Header: ${header}`,
        });
      }
    }
  }

  // Detect from HTML meta generators
  const metaGeneratorRegex =
    /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaGeneratorRegex.exec(html)) !== null) {
    const content = metaMatch[1];
    for (const rule of HTML_VERSION_RULES) {
      const vMatch = content.match(rule.pattern);
      if (vMatch) {
        detections.push({
          tech: rule.tech,
          version: `${vMatch[1]}.${vMatch[2]}.${vMatch[3] || "0"}`,
          major: parseInt(vMatch[1], 10),
          minor: parseInt(vMatch[2], 10),
          patch: parseInt(vMatch[3] || "0", 10),
          source: `Meta generator: ${content}`,
        });
      }
    }
  }

  // Detect from HTML/JS content
  for (const rule of HTML_VERSION_RULES) {
    const vMatch = html.match(rule.pattern);
    if (vMatch) {
      const existing = detections.find(
        (d) =>
          d.tech === rule.tech &&
          d.major === parseInt(vMatch[1], 10)
      );
      if (!existing) {
        detections.push({
          tech: rule.tech,
          version: `${vMatch[1]}.${vMatch[2]}.${vMatch[3] || "0"}`,
          major: parseInt(vMatch[1], 10),
          minor: parseInt(vMatch[2], 10),
          patch: parseInt(vMatch[3] || "0", 10),
          source: `HTML content match: ${rule.pattern.source}`,
        });
      }
    }
  }

  // Check detected versions against vulnerability rules
  for (const detection of detections) {
    // Check header-based rules
    for (const rule of VULN_RULES) {
      if (
        rule.tech === detection.tech &&
        rule.isVulnerable(detection.major, detection.minor, detection.patch) &&
        !reportedCves.has(`${rule.tech}:${rule.cve}`)
      ) {
        reportedCves.add(`${rule.tech}:${rule.cve}`);
        findings.push(
          makeFinding({
            severity: rule.severity,
            category: "Known Vulnerabilities",
            title: `${detection.tech} ${detection.version} - ${rule.cve}`,
            description: `${rule.description} Detected version: ${detection.version}.`,
            evidence: `${detection.source}. Version ${detection.version} matches vulnerability rule for ${rule.cve}.`,
            remediation: `Update ${detection.tech} to the latest stable version. Apply all security patches. Review the CVE details at https://nvd.nist.gov/vuln/detail/${rule.cve}.`,
            cwe_id: "CWE-1395",
          })
        );
      }
    }

    // Check HTML-based rules
    for (const rule of HTML_VERSION_RULES) {
      if (
        rule.tech === detection.tech &&
        rule.isVulnerable(detection.major, detection.minor, detection.patch) &&
        !reportedCves.has(`${rule.tech}:${rule.cve}`)
      ) {
        reportedCves.add(`${rule.tech}:${rule.cve}`);
        findings.push(
          makeFinding({
            severity: rule.severity,
            category: "Known Vulnerabilities",
            title: `${detection.tech} ${detection.version} - ${rule.cve}`,
            description: `${rule.description} Detected version: ${detection.version}.`,
            evidence: `${detection.source}. Version ${detection.version} matches vulnerability rule for ${rule.cve}.`,
            remediation: `Update ${detection.tech} to the latest stable version. Review the CVE details at https://nvd.nist.gov/vuln/detail/${rule.cve}.`,
            cwe_id: "CWE-1395",
          })
        );
      }
    }
  }

  // Report detected versions even if no known vulnerability matched
  for (const detection of detections) {
    const hasVuln = findings.some(
      (f) => f.title.includes(detection.tech) && f.title.includes(detection.version)
    );
    if (!hasVuln) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Known Vulnerabilities",
          title: `${detection.tech} ${detection.version} detected`,
          description: `${detection.tech} version ${detection.version} was detected. While no known critical vulnerability was matched, ensure it is kept up to date.`,
          evidence: detection.source,
          remediation: `Keep ${detection.tech} updated to the latest stable version. Regularly check for security advisories.`,
          cwe_id: "CWE-1395",
        })
      );
    }
  }

  return findings;
}

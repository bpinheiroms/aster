import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

/**
 * Extract all script src URLs from HTML (both inline and external).
 */
function extractScriptUrls(html: string, baseUrl: string): string[] {
  const urls: string[] = [];
  const regex = /<script[^>]+src=["']([^"']+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], baseUrl).href;
      // Only include same-origin scripts
      if (new URL(resolved).origin === new URL(baseUrl).origin) {
        urls.push(resolved);
      }
    } catch {
      // skip invalid URLs
    }
  }
  return urls;
}

interface PatternCheck {
  name: string;
  pattern: RegExp;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  title: string;
  description: string;
  remediation: string;
  cwe_id: string;
}

const JS_PATTERNS: PatternCheck[] = [
  {
    name: "AWS Access Key",
    pattern: /AKIA[0-9A-Z]{16}/,
    severity: "CRITICAL",
    category: "JavaScript Analysis",
    title: "AWS access key found in JavaScript",
    description:
      "An AWS access key ID was found hardcoded in client-side JavaScript. This allows attackers to access AWS resources using these credentials.",
    remediation:
      "Immediately rotate the exposed AWS key. Never embed AWS credentials in client-side code. Use backend proxy endpoints or temporary credentials via STS.",
    cwe_id: "CWE-798",
  },
  {
    name: "Private Key",
    pattern: /-----BEGIN (?:RSA )?PRIVATE KEY-----/,
    severity: "CRITICAL",
    category: "JavaScript Analysis",
    title: "Private key found in JavaScript",
    description:
      "A private key (RSA or other) was found in client-side JavaScript. Private keys must never be exposed to clients.",
    remediation:
      "Immediately revoke and regenerate the exposed key. Store private keys securely on the server side only.",
    cwe_id: "CWE-321",
  },
  {
    name: "Hardcoded API Key",
    pattern: /(?:api[_-]?key|apikey|secret|token)\s*[:=]\s*['"][A-Za-z0-9_\-]{20,}['"]/i,
    severity: "HIGH",
    category: "JavaScript Analysis",
    title: "Hardcoded API key or secret in JavaScript",
    description:
      "A potential API key, secret, or token was found hardcoded in client-side JavaScript. Attackers can extract and abuse these credentials.",
    remediation:
      "Remove hardcoded secrets from client-side code. Use environment variables on the server side and proxy API calls through your backend.",
    cwe_id: "CWE-798",
  },
  {
    name: "Hardcoded JWT",
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
    severity: "HIGH",
    category: "JavaScript Analysis",
    title: "Hardcoded JWT token in JavaScript",
    description:
      "A JSON Web Token (JWT) was found hardcoded in client-side JavaScript. This may grant unauthorized access to APIs or services.",
    remediation:
      "Remove hardcoded JWTs. Tokens should be obtained dynamically through authentication flows and stored securely (httpOnly cookies or secure storage).",
    cwe_id: "CWE-798",
  },
  {
    name: "Firebase Config",
    pattern: /(?:apiKey.*firebase|firebaseConfig\s*=\s*\{[\s\S]{10,200}apiKey)/i,
    severity: "MEDIUM",
    category: "JavaScript Analysis",
    title: "Firebase configuration with API key exposed",
    description:
      "Firebase configuration including API keys is exposed in client-side JavaScript. While Firebase keys are semi-public, they should be protected by security rules.",
    remediation:
      "Ensure Firebase Security Rules are properly configured to restrict data access. Enable App Check to prevent API abuse.",
    cwe_id: "CWE-200",
  },
  {
    name: "Internal/Staging URL",
    pattern: /https?:\/\/(?:staging|dev|internal|test|localhost|127\.0\.0\.1)[^\s'"]+/i,
    severity: "MEDIUM",
    category: "JavaScript Analysis",
    title: "Internal or staging URL found in JavaScript",
    description:
      "References to internal, staging, development, or localhost URLs were found in production JavaScript. This reveals internal infrastructure and may allow direct access to non-production systems.",
    remediation:
      "Remove references to internal URLs from production builds. Use environment-specific configuration to set API endpoints.",
    cwe_id: "CWE-200",
  },
  {
    name: "Dangerous Function",
    pattern: /(?:eval|Function)\s*\(/,
    severity: "MEDIUM",
    category: "JavaScript Analysis",
    title: "Dangerous JavaScript function usage detected",
    description:
      "Usage of eval() or Function() constructor was detected. These functions can execute arbitrary code and are a common source of XSS and code injection vulnerabilities.",
    remediation:
      "Replace eval() and Function() calls with safer alternatives. Use JSON.parse() for JSON data and template literals or DOM APIs for dynamic content.",
    cwe_id: "CWE-95",
  },
  {
    name: "Security TODO/FIXME",
    pattern: /(?:TODO|FIXME|HACK|XXX).*(?:auth|security|password|credential|secret|token|key)/i,
    severity: "INFO",
    category: "JavaScript Analysis",
    title: "Security-related TODO/FIXME comment in JavaScript",
    description:
      "A TODO, FIXME, HACK, or XXX comment related to authentication, security, or credentials was found. This may indicate incomplete security implementations.",
    remediation:
      "Review and address all security-related TODO/FIXME comments before deploying to production.",
    cwe_id: "CWE-546",
  },
  {
    name: "Exposed Server Path",
    pattern: /(?:\/home\/\w+|\/var\/www\/|\/app\/src\/|\/usr\/local\/|C:\\\\Users\\\\)/,
    severity: "LOW",
    category: "JavaScript Analysis",
    title: "Server file path exposed in JavaScript",
    description:
      "Internal server file paths were found in client-side JavaScript, likely from build artifacts or error messages. This reveals the server's directory structure.",
    remediation:
      "Configure the build process to strip source file path information. Use source map remapping to hide server paths.",
    cwe_id: "CWE-200",
  },
];

export async function checkJsAnalysis(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const baseUrl = url.replace(/\/$/, "");

  // Fetch the main page HTML
  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  // Extract script URLs and limit to first 5 same-origin scripts
  const scriptUrls = extractScriptUrls(html, baseUrl).slice(0, 5);

  // Also extract inline script content
  const inlineScripts: string[] = [];
  const inlineRegex = /<script(?:\s[^>]*)?>(?!<)([\s\S]*?)<\/script>/gi;
  let inlineMatch: RegExpExecArray | null;
  while ((inlineMatch = inlineRegex.exec(html)) !== null) {
    const content = inlineMatch[1].trim();
    if (content.length > 10 && !inlineMatch[0].includes(" src=")) {
      inlineScripts.push(content);
    }
  }

  // Download external JS files with concurrency limit
  const jsContents: { source: string; content: string }[] = [];

  // Add inline scripts
  for (let i = 0; i < inlineScripts.length; i++) {
    jsContents.push({ source: `inline-script-${i + 1}`, content: inlineScripts[i] });
  }

  // Download external scripts
  const downloadTasks = scriptUrls.map((jsUrl) => async () => {
    try {
      const resp = await safeFetch(jsUrl);
      if (resp.status === 200) {
        const ct = resp.headers.get("content-type") || "";
        // Only process JS content, limit size to 1MB
        if (ct.includes("javascript") || ct.includes("text/") || jsUrl.endsWith(".js")) {
          const body = await resp.text();
          if (body.length <= 1_000_000) {
            jsContents.push({ source: jsUrl, content: body });
          }
        }
      }
    } catch {
      // skip unreachable scripts
    }
  });

  await runWithConcurrency(downloadTasks, 5);

  // Track which patterns have already produced findings to avoid excessive duplication
  const foundPatterns = new Set<string>();

  // Analyze each JS source
  for (const { source, content } of jsContents) {
    for (const check of JS_PATTERNS) {
      if (foundPatterns.has(check.name)) continue;

      const match = check.pattern.exec(content);
      if (match) {
        // Get surrounding context (up to 80 chars on each side)
        const start = Math.max(0, match.index - 80);
        const end = Math.min(content.length, match.index + match[0].length + 80);
        const context = content.substring(start, end).replace(/\n/g, " ").trim();

        // For critical findings like AWS keys, mask part of the key
        let evidenceContext = context;
        if (check.name === "AWS Access Key") {
          evidenceContext = evidenceContext.replace(/(AKIA[0-9A-Z]{4})[0-9A-Z]{12}/, "$1************");
        }
        if (check.name === "Private Key") {
          evidenceContext = "-----BEGIN PRIVATE KEY----- [REDACTED]";
        }

        const sourceLabel = source.startsWith("http")
          ? new URL(source).pathname
          : source;

        findings.push(
          makeFinding({
            severity: check.severity,
            category: check.category,
            title: check.title,
            description: check.description,
            evidence: `Found in ${sourceLabel}: ...${evidenceContext}...`,
            remediation: check.remediation,
            cwe_id: check.cwe_id,
          })
        );

        foundPatterns.add(check.name);
      }
    }
  }

  return findings;
}

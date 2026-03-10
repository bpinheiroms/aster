import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

/** Baseline response from a known-fake path, used to detect soft-404 sites */
interface SoftNotFoundBaseline {
  bodyLength: number;
  isSoft404: boolean;
}

interface SensitivePath {
  path: string;
  desc: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  cwe: string;
  /** Content pattern to confirm real content */
  contentPattern?: RegExp;
  /** Whether the path is expected to return HTML */
  expectsHtml?: boolean;
  /** Legacy PHP-only entry */
  legacy?: boolean;
}

/** File extensions that should never return HTML content */
const NON_HTML_EXTENSIONS = /\.(sql|env|git|zip|tar\.gz|log|yml|yaml|json|xml|txt|lock|py|php|bak|db)$/i;

const SENSITIVE_PATHS: SensitivePath[] = [
  { path: "/.env", desc: "Environment configuration file", severity: "HIGH", cwe: "CWE-538", contentPattern: /^\w+=.+/m },
  { path: "/.git/config", desc: "Git repository configuration", severity: "HIGH", cwe: "CWE-538", contentPattern: /\[core\]|\[remote/ },
  { path: "/.DS_Store", desc: "macOS directory metadata file", severity: "LOW", cwe: "CWE-538" },
  { path: "/server-status", desc: "Apache server status page", severity: "MEDIUM", cwe: "CWE-200", expectsHtml: true, contentPattern: /server.?status|apache|uptime/i },
  { path: "/backup.sql", desc: "SQL backup file", severity: "CRITICAL", cwe: "CWE-538", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },
  { path: "/debug", desc: "Debug endpoint", severity: "MEDIUM", cwe: "CWE-200", expectsHtml: true, contentPattern: /debug|inspect|trace|stack/i },
  { path: "/trace", desc: "Trace endpoint", severity: "MEDIUM", cwe: "CWE-200" },
  { path: "/elmah.axd", desc: "ELMAH error log", severity: "MEDIUM", cwe: "CWE-200", expectsHtml: true, contentPattern: /elmah|error/i },
  { path: "/actuator", desc: "Spring Boot Actuator", severity: "MEDIUM", cwe: "CWE-200", contentPattern: /actuator|self|href/i },
  { path: "/actuator/health", desc: "Spring Boot health endpoint", severity: "LOW", cwe: "CWE-200", contentPattern: /status|UP|DOWN/i },
  { path: "/.svn/entries", desc: "SVN repository metadata", severity: "MEDIUM", cwe: "CWE-538" },
  // Legacy PHP-only entries
  { path: "/wp-config.php", desc: "WordPress configuration file", severity: "HIGH", cwe: "CWE-538", legacy: true },
  { path: "/phpinfo.php", desc: "PHP info page", severity: "HIGH", cwe: "CWE-200", legacy: true, expectsHtml: true, contentPattern: /phpinfo|PHP Version/i },
];

const INFORMATIONAL_PATHS = [
  { path: "/robots.txt", desc: "Robots.txt file", contentPattern: /User-agent|Disallow|Allow|Sitemap/i },
  { path: "/.well-known/security.txt", desc: "Security.txt file", contentPattern: /Contact:|Expires:/i },
  { path: "/sitemap.xml", desc: "Sitemap XML", contentPattern: /<urlset|<sitemapindex/i },
  { path: "/api/docs", desc: "API documentation", expectsHtml: true },
  { path: "/swagger.json", desc: "Swagger/OpenAPI specification", contentPattern: /swagger|openapi/i },
  { path: "/graphql", desc: "GraphQL endpoint" },
  { path: "/api/v1", desc: "API v1 endpoint" },
  { path: "/api/v2", desc: "API v2 endpoint" },
  { path: "/_next/data", desc: "Next.js data directory" },
];

const DIRECTORY_PATHS = [
  "/images/",
  "/uploads/",
  "/assets/",
  "/static/",
  "/backup/",
  "/tmp/",
  "/logs/",
];

function isHtmlShell(body: string): boolean {
  return /<!DOCTYPE|<html/i.test(body);
}

/** Detect SPA framework shells that serve the same HTML for ALL routes */
function isSpaShell(body: string): boolean {
  if (/__NEXT_DATA__|_next\/static|<div id="__next"/i.test(body)) return true;
  if (/__NUXT__|_nuxt\//i.test(body)) return true;
  if (/<app-root/i.test(body)) return true;
  if (/__sveltekit/i.test(body)) return true;
  if (/__remixContext|__remix/i.test(body)) return true;
  if (/___gatsby/i.test(body)) return true;
  if (/<div id="(root|app)">\s*<\/div>/i.test(body) && /\.(js|chunk)\b/i.test(body)) return true;
  return false;
}

function isSimilarLength(bodyLength: number, baselineLength: number, tolerance: number): boolean {
  if (baselineLength === 0) return bodyLength === 0;
  const ratio = Math.abs(bodyLength - baselineLength) / baselineLength;
  return ratio <= tolerance;
}

function isLikelyContent(
  resp: Response,
  body: string,
  entry: { contentPattern?: RegExp; expectsHtml?: boolean; path?: string },
  baseline: SoftNotFoundBaseline | null
): boolean {
  if (resp.status !== 200 || body.length === 0) return false;

  // Filter out generic error pages masquerading as 200
  if (body.length < 50 && /not found|404|error/i.test(body)) return false;

  const ct = (resp.headers.get("content-type") || "").toLowerCase();
  const path = entry.path || "";
  const pathLooksNonHtml = NON_HTML_EXTENSIONS.test(path);

  // ── SPA shell detection ─────────────────────────────────────────────────
  if (isSpaShell(body)) {
    if (baseline && isSimilarLength(body.length, baseline.bodyLength, 0.20)) {
      return false;
    }
    if (entry.expectsHtml && !pathLooksNonHtml) {
      return false;
    }
  }

  // ── Soft-404 detection ───────────────────────────────────────────────────
  if (baseline?.isSoft404) {
    if (isSimilarLength(body.length, baseline.bodyLength, 0.15)) {
      if (!entry.contentPattern || !entry.contentPattern.test(body)) {
        return false;
      }
    }
  }

  // ── Non-HTML files that returned HTML ────────────────────────────────────
  if (pathLooksNonHtml) {
    if (ct.includes("text/html")) return false;
    if (isHtmlShell(body)) return false;
  }

  // ── HTML pages: compare against soft-404 baseline ────────────────────────
  if (entry.expectsHtml && baseline?.isSoft404) {
    if (isSimilarLength(body.length, baseline.bodyLength, 0.10)) {
      return false;
    }
  }

  // ── Content pattern validation ───────────────────────────────────────────
  if (entry.contentPattern && !entry.contentPattern.test(body)) return false;

  return true;
}

/**
 * Detect whether the target looks like it uses PHP.
 */
function detectPHP(headers: Headers, body: string): boolean {
  const poweredBy = headers.get("x-powered-by") || "";
  const server = headers.get("server") || "";
  const setCookie = headers.get("set-cookie") || "";
  return (
    /php/i.test(poweredBy) ||
    /php/i.test(server) ||
    /PHPSESSID/i.test(setCookie) ||
    /wp-content|wp-includes|wordpress/i.test(body) ||
    /joomla/i.test(body)
  );
}

export async function checkInfoDisclosure(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const baseUrl = url.replace(/\/$/, "");

  // ── Fetch baseline: main page + known-fake path for soft-404 detection ──
  let baseline: SoftNotFoundBaseline | null = null;
  let phpDetected = false;

  try {
    const [mainResp, fakeResp] = await Promise.all([
      safeFetch(baseUrl, { redirect: "manual" }).then(async (r) => ({
        headers: r.headers,
        body: await r.text(),
        status: r.status,
      })),
      safeFetch(`${baseUrl}/aster-definitely-not-exists-12345`, { redirect: "manual" }).then(
        async (r) => ({ body: await r.text(), status: r.status })
      ),
    ]);

    phpDetected = detectPHP(mainResp.headers, mainResp.body);

    if (fakeResp.status === 200 && fakeResp.body.length > 0) {
      baseline = { bodyLength: fakeResp.body.length, isSoft404: true };
    } else {
      baseline = { bodyLength: fakeResp.body.length, isSoft404: false };
    }
  } catch {
    // If baseline fetch fails, proceed without soft-404 detection
  }

  // Filter out legacy paths if PHP not detected
  const pathsToCheck = phpDetected
    ? SENSITIVE_PATHS
    : SENSITIVE_PATHS.filter((p) => !p.legacy);

  // Check sensitive paths in parallel
  const sensitiveChecks = pathsToCheck.map(async ({ path, desc, severity, cwe, contentPattern, expectsHtml }) => {
    try {
      const resp = await safeFetch(`${baseUrl}${path}`, { redirect: "manual" });
      if (resp.status === 200) {
        const body = await resp.text();
        if (isLikelyContent(resp, body, { contentPattern, expectsHtml, path }, baseline)) {
          findings.push(
            makeFinding({
              severity,
              category: "Information Disclosure",
              title: `Sensitive file accessible: ${path}`,
              description: `${desc} is publicly accessible. This may expose sensitive configuration, credentials, or internal information.`,
              evidence: `GET ${path} returned HTTP ${resp.status} (${body.length} bytes). Preview: ${body.substring(0, 200)}`,
              remediation: `Restrict access to ${path} by configuring the web server to deny requests to this path.`,
              cwe_id: cwe,
            })
          );
        }
      }
    } catch {
      // Timeout or connection error, skip
    }
  });

  // Check informational paths
  const infoChecks = INFORMATIONAL_PATHS.map(async ({ path, desc, contentPattern, expectsHtml }) => {
    try {
      const resp = await safeFetch(`${baseUrl}${path}`, { redirect: "manual" });
      if (resp.status === 200) {
        const body = await resp.text();
        if (body.length > 10 && isLikelyContent(resp, body, { contentPattern, expectsHtml, path }, baseline)) {
          findings.push(
            makeFinding({
              severity: "INFO",
              category: "Information Disclosure",
              title: `${desc} found at ${path}`,
              description: `${desc} is accessible and may reveal site structure or internal endpoints.`,
              evidence: `GET ${path} returned HTTP ${resp.status} (${body.length} bytes).`,
              remediation: `Review the contents of ${path} to ensure no sensitive information is exposed.`,
              cwe_id: "CWE-200",
            })
          );
        }
      }
    } catch {
      // Skip
    }
  });

  // Check for directory listing
  const dirChecks = DIRECTORY_PATHS.map(async (path) => {
    try {
      const resp = await safeFetch(`${baseUrl}${path}`);
      if (resp.status === 200) {
        const body = await resp.text();
        if (/index of|directory listing|parent directory/i.test(body)) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Information Disclosure",
              title: `Directory listing enabled at ${path}`,
              description:
                "Directory listing is enabled, allowing attackers to browse server file structure and discover sensitive files.",
              evidence: `GET ${path} returned a directory listing page.`,
              remediation:
                "Disable directory listing in the web server configuration.",
              cwe_id: "CWE-548",
            })
          );
        }
      }
    } catch {
      // Skip
    }
  });

  // Check for stack traces in error responses
  const errorCheck = async () => {
    try {
      const resp = await safeFetch(`${baseUrl}/<script>alert(1)</script>`);
      const body = await resp.text();
      const stackPatterns = [
        /at\s+\w+\s+\(.*:\d+:\d+\)/,
        /Traceback \(most recent call/i,
        /Exception in thread/i,
        /stack trace/i,
        /Fatal error/i,
        /Parse error/i,
        /Warning:.*on line \d+/i,
      ];
      for (const pattern of stackPatterns) {
        if (pattern.test(body)) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Information Disclosure",
              title: "Stack trace or error details exposed",
              description:
                "The application returns detailed error information including stack traces, which reveals internal implementation details to attackers.",
              evidence: `Malformed request returned error details matching pattern: ${pattern.source}`,
              remediation:
                "Configure the application to show generic error pages in production and log detailed errors server-side only.",
              cwe_id: "CWE-209",
            })
          );
          break;
        }
      }
    } catch {
      // Skip
    }
  };

  // Check version disclosure in headers
  const versionCheck = async () => {
    try {
      const resp = await safeFetch(url);
      const headersToCheck = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"];
      for (const name of headersToCheck) {
        const value = resp.headers.get(name);
        if (value && /\d+\.\d+/.test(value)) {
          findings.push(
            makeFinding({
              severity: "LOW",
              category: "Information Disclosure",
              title: `Version disclosed in ${name} header`,
              description: `The ${name} header contains a version number, helping attackers identify specific software versions with known vulnerabilities.`,
              evidence: `${name}: ${value}`,
              remediation: `Remove version information from the ${name} header.`,
              cwe_id: "CWE-200",
            })
          );
        }
      }
    } catch {
      // Skip
    }
  };

  await Promise.allSettled([
    ...sensitiveChecks,
    ...infoChecks,
    ...dirChecks,
    errorCheck(),
    versionCheck(),
  ]);

  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

interface SensitiveFile {
  path: string;
  desc: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  /** Optional pattern to confirm it's real content, not a generic error page */
  contentPattern?: RegExp;
  /** Category: "legacy" entries only run when PHP/WordPress is detected */
  category?: "legacy";
  /** Whether the path is expected to return HTML (admin panels, docs, etc.) */
  expectsHtml?: boolean;
}

/** Baseline response from a known-fake path, used to detect soft-404 sites */
interface SoftNotFoundBaseline {
  bodyLength: number;
  bodySnippet: string;
  isSoft404: boolean;
}

// ─── Modern framework paths ────────────────────────────────────────────────
const MODERN_PATHS: SensitiveFile[] = [
  { path: "/.next/build-manifest.json", desc: "Next.js build manifest", severity: "MEDIUM", contentPattern: /pages|polyfillFiles|devFiles/i },
  { path: "/build/manifest.json", desc: "SvelteKit build manifest", severity: "MEDIUM", contentPattern: /"[^"]+\.(js|css)"/ },
  { path: "/_app/version.json", desc: "SvelteKit version info", severity: "INFO", contentPattern: /"version"/ },
  { path: "/.vite/manifest.json", desc: "Vite build manifest", severity: "MEDIUM", contentPattern: /"file"\s*:/ },
  { path: "/api/__coverage__", desc: "Test coverage endpoint left in production", severity: "HIGH", contentPattern: /statements|branches|functions/i },
  { path: "/.well-known/openid-configuration", desc: "OpenID Connect configuration", severity: "INFO", contentPattern: /issuer|authorization_endpoint/i },
  { path: "/_debug", desc: "Debug panel", severity: "HIGH", expectsHtml: true, contentPattern: /debug|inspect|trace/i },
  { path: "/debug.json", desc: "Debug JSON endpoint", severity: "HIGH", contentPattern: /\{/ },
  { path: "/api/trpc", desc: "tRPC API endpoint", severity: "INFO", contentPattern: /trpc|result|error/i },
];

// ─── Core sensitive files (non-legacy) ─────────────────────────────────────
const SENSITIVE_FILES: SensitiveFile[] = [
  // Backup files - CRITICAL
  { path: "/backup.zip", desc: "Backup archive", severity: "CRITICAL" },
  { path: "/backup.tar.gz", desc: "Backup tar archive", severity: "CRITICAL" },
  { path: "/backup.sql", desc: "SQL backup file", severity: "CRITICAL", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },
  { path: "/db.sql", desc: "Database dump", severity: "CRITICAL", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },
  { path: "/dump.sql", desc: "Database dump", severity: "CRITICAL", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },
  { path: "/database.sql", desc: "Database dump", severity: "CRITICAL", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },
  { path: "/data.sql", desc: "Database data file", severity: "CRITICAL", contentPattern: /CREATE|INSERT|DROP|ALTER|SELECT/i },

  // Source code repositories - CRITICAL
  { path: "/.git/HEAD", desc: "Git repository HEAD", severity: "CRITICAL", contentPattern: /ref: refs\// },
  { path: "/.git/config", desc: "Git repository config", severity: "CRITICAL", contentPattern: /\[core\]|\[remote/ },
  { path: "/.svn/entries", desc: "SVN repository metadata", severity: "CRITICAL" },
  { path: "/.svn/wc.db", desc: "SVN working copy database", severity: "CRITICAL" },
  { path: "/.hg/store", desc: "Mercurial repository store", severity: "CRITICAL" },
  { path: "/.bzr/README", desc: "Bazaar repository", severity: "HIGH" },
  { path: "/CVS/Root", desc: "CVS repository root", severity: "HIGH" },

  // Environment and config files - CRITICAL
  { path: "/.env", desc: "Environment configuration file", severity: "CRITICAL", contentPattern: /^\w+=.+/m },
  { path: "/.env.local", desc: "Local environment config", severity: "CRITICAL", contentPattern: /^\w+=.+/m },
  { path: "/.env.production", desc: "Production environment config", severity: "CRITICAL", contentPattern: /^\w+=.+/m },
  { path: "/.env.backup", desc: "Environment config backup", severity: "CRITICAL", contentPattern: /^\w+=.+/m },

  // Application configs - HIGH (non-PHP)
  { path: "/config.yml", desc: "YAML configuration file", severity: "HIGH", contentPattern: /:\s+\S/ },
  { path: "/config.json", desc: "JSON configuration file", severity: "HIGH", contentPattern: /\{/ },
  { path: "/database.yml", desc: "Database configuration", severity: "HIGH", contentPattern: /:\s+\S/ },
  { path: "/application.yml", desc: "Application configuration", severity: "HIGH", contentPattern: /:\s+\S/ },
  { path: "/config/database.yml", desc: "Rails database config", severity: "HIGH", contentPattern: /:\s+\S/ },

  // Log files - MEDIUM
  { path: "/error.log", desc: "Error log file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/access.log", desc: "Access log file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/debug.log", desc: "Debug log file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/app.log", desc: "Application log file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/logs/error.log", desc: "Error log file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/log.txt", desc: "Log text file", severity: "MEDIUM", contentPattern: /\d{4}[-\/]\d{2}[-\/]\d{2}|\[error\]|\[warn\]/i },
  { path: "/tmp/logs", desc: "Temporary logs directory", severity: "MEDIUM" },

  // Admin panels - HIGH (non-PHP-specific)
  { path: "/admin", desc: "Admin panel", severity: "HIGH", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },
  { path: "/admin/", desc: "Admin panel", severity: "HIGH", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },
  { path: "/administrator", desc: "Administrator panel", severity: "HIGH", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },
  { path: "/admin/login", desc: "Admin login page", severity: "HIGH", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },
  { path: "/webmail", desc: "Webmail interface", severity: "HIGH", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },

  // Debug/Dev endpoints - MEDIUM (non-PHP)
  { path: "/debug", desc: "Debug endpoint", severity: "MEDIUM", expectsHtml: true, contentPattern: /debug|inspect|trace|stack/i },
  { path: "/trace", desc: "Trace endpoint", severity: "MEDIUM" },
  { path: "/test", desc: "Test page", severity: "MEDIUM", expectsHtml: true },
  { path: "/_profiler", desc: "Symfony profiler", severity: "HIGH", expectsHtml: true, contentPattern: /profiler|symfony|debug/i },
  { path: "/elmah.axd", desc: "ELMAH error log", severity: "MEDIUM", expectsHtml: true, contentPattern: /elmah|error/i },
  { path: "/server-status", desc: "Apache server status", severity: "MEDIUM", expectsHtml: true, contentPattern: /server.?status|apache|uptime/i },
  { path: "/server-info", desc: "Apache server info", severity: "MEDIUM", expectsHtml: true, contentPattern: /server.?info|module|apache/i },

  // Server config files - HIGH
  { path: "/.htaccess", desc: "Apache htaccess config", severity: "HIGH", contentPattern: /RewriteRule|Deny|Allow|Require/i },
  { path: "/.htpasswd", desc: "Apache password file", severity: "CRITICAL", contentPattern: /\$apr1\$|\$2[ayb]\$|:{SHA}/ },
  { path: "/web.config", desc: "IIS web configuration", severity: "HIGH", contentPattern: /<configuration/ },
  { path: "/crossdomain.xml", desc: "Flash cross-domain policy", severity: "MEDIUM", contentPattern: /cross-domain-policy/ },
  { path: "/clientaccesspolicy.xml", desc: "Silverlight access policy", severity: "MEDIUM", contentPattern: /access-policy/ },

  // Package/dependency files - INFO
  { path: "/package.json", desc: "Node.js package manifest", severity: "INFO", contentPattern: /"name"\s*:/ },
  { path: "/composer.json", desc: "PHP Composer manifest", severity: "INFO", contentPattern: /"require"\s*:/ },
  { path: "/composer.lock", desc: "PHP Composer lockfile", severity: "INFO", contentPattern: /"packages"\s*:/ },
  { path: "/Gemfile", desc: "Ruby Gemfile", severity: "INFO", contentPattern: /gem\s+['"]/ },
  { path: "/requirements.txt", desc: "Python requirements file", severity: "INFO", contentPattern: /==|>=|~=/ },
  { path: "/Dockerfile", desc: "Docker build file", severity: "MEDIUM", contentPattern: /^FROM\s+/m },
  { path: "/docker-compose.yml", desc: "Docker Compose config", severity: "MEDIUM", contentPattern: /services:/ },
  { path: "/.dockerignore", desc: "Docker ignore file", severity: "INFO" },
  { path: "/Makefile", desc: "Build Makefile", severity: "INFO", contentPattern: /^\w+:/m },
  { path: "/Gruntfile.js", desc: "Grunt build file", severity: "INFO" },
  { path: "/gulpfile.js", desc: "Gulp build file", severity: "INFO" },

  // Node/JS files - INFO
  { path: "/node_modules/.package-lock.json", desc: "Node modules lockfile", severity: "INFO", contentPattern: /"name"\s*:/ },
  { path: "/.npmrc", desc: "npm configuration", severity: "MEDIUM", contentPattern: /registry|token/i },
  { path: "/.yarnrc", desc: "Yarn configuration", severity: "INFO" },
  { path: "/yarn.lock", desc: "Yarn lockfile", severity: "INFO", contentPattern: /resolved/ },
  { path: "/bun.lock", desc: "Bun lockfile", severity: "INFO" },

  // API documentation - INFO
  { path: "/swagger.json", desc: "Swagger API specification", severity: "INFO", contentPattern: /swagger|openapi/i },
  { path: "/swagger.yaml", desc: "Swagger API specification", severity: "INFO", contentPattern: /swagger|openapi/i },
  { path: "/openapi.json", desc: "OpenAPI specification", severity: "INFO", contentPattern: /openapi/i },
  { path: "/openapi.yaml", desc: "OpenAPI specification", severity: "INFO", contentPattern: /openapi/i },
  { path: "/api-docs", desc: "API documentation", severity: "INFO", expectsHtml: true },
  { path: "/swagger-ui", desc: "Swagger UI", severity: "INFO", expectsHtml: true, contentPattern: /swagger/i },
  { path: "/swagger-ui.html", desc: "Swagger UI page", severity: "INFO", expectsHtml: true, contentPattern: /swagger/i },
  { path: "/redoc", desc: "ReDoc API documentation", severity: "INFO", expectsHtml: true, contentPattern: /redoc|openapi/i },

  // IDE files - INFO
  { path: "/.idea/workspace.xml", desc: "IntelliJ IDEA workspace", severity: "MEDIUM", contentPattern: /<project/ },
  { path: "/.vscode/settings.json", desc: "VS Code settings", severity: "INFO", contentPattern: /\{/ },
  { path: "/.project", desc: "Eclipse project file", severity: "INFO", contentPattern: /<projectDescription/ },
  { path: "/.classpath", desc: "Eclipse classpath file", severity: "INFO", contentPattern: /<classpath/ },

  // Modern framework paths
  ...MODERN_PATHS,
];

// ─── Legacy (PHP/WordPress-centric) paths ──────────────────────────────────
const LEGACY_FILES: SensitiveFile[] = [
  { path: "/config.php", desc: "PHP configuration file", severity: "HIGH", category: "legacy" },
  { path: "/wp-config.php", desc: "WordPress configuration", severity: "HIGH", category: "legacy" },
  { path: "/wp-config.php.bak", desc: "WordPress config backup", severity: "CRITICAL", category: "legacy" },
  { path: "/configuration.php", desc: "Joomla configuration", severity: "HIGH", category: "legacy" },
  { path: "/LocalSettings.php", desc: "MediaWiki configuration", severity: "HIGH", category: "legacy" },
  { path: "/settings.py", desc: "Django settings file", severity: "HIGH", category: "legacy" },
  { path: "/wp-admin", desc: "WordPress admin panel", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email/i },
  { path: "/wp-login.php", desc: "WordPress login page", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /login|sign.?in|password|username|email|wp-login/i },
  { path: "/phpmyadmin", desc: "phpMyAdmin interface", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /phpmyadmin|pma|mysql/i },
  { path: "/pma", desc: "phpMyAdmin (short alias)", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /phpmyadmin|pma|mysql/i },
  { path: "/adminer", desc: "Adminer database manager", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /adminer|login|database/i },
  { path: "/adminer.php", desc: "Adminer database manager", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /adminer|login|database/i },
  { path: "/cpanel", desc: "cPanel control panel", severity: "HIGH", category: "legacy", expectsHtml: true, contentPattern: /cpanel|login|sign.?in/i },
  { path: "/test.php", desc: "PHP test page", severity: "MEDIUM", category: "legacy" },
  { path: "/info.php", desc: "PHP info page", severity: "HIGH", category: "legacy", contentPattern: /phpinfo|PHP Version/i },
  { path: "/phpinfo.php", desc: "PHP info page", severity: "HIGH", category: "legacy", contentPattern: /phpinfo|PHP Version/i },
];

/** File extensions that should never return HTML content */
const NON_HTML_EXTENSIONS = /\.(sql|env|git|zip|tar\.gz|log|yml|yaml|json|xml|txt|lock|py|php|bak|db|npmrc|yarnrc|dockerignore)$/i;

/**
 * Detect whether a response is a SPA/framework shell page rather than actual file content.
 */
function isHtmlShell(body: string): boolean {
  return /<!DOCTYPE|<html/i.test(body);
}

/**
 * Detect SPA framework shells that serve the same HTML for ALL routes.
 * These return HTTP 200 with a generic app shell — auth checks happen client-side.
 */
function isSpaShell(body: string): boolean {
  // Next.js
  if (/__NEXT_DATA__|_next\/static|<div id="__next"/i.test(body)) return true;
  // Nuxt.js
  if (/__NUXT__|_nuxt\//i.test(body)) return true;
  // Angular
  if (/<app-root/i.test(body)) return true;
  // SvelteKit
  if (/__sveltekit/i.test(body)) return true;
  // Remix
  if (/__remixContext|__remix/i.test(body)) return true;
  // Gatsby
  if (/___gatsby/i.test(body)) return true;
  // Generic React/Vue SPA shell (empty root div + JS bundles)
  if (/<div id="(root|app)">\s*<\/div>/i.test(body) && /\.(js|chunk)\b/i.test(body)) return true;
  return false;
}

/**
 * Check whether the response length is within a tolerance of the baseline (soft-404) length.
 */
function isSimilarLength(bodyLength: number, baselineLength: number, tolerance: number): boolean {
  if (baselineLength === 0) return bodyLength === 0;
  const ratio = Math.abs(bodyLength - baselineLength) / baselineLength;
  return ratio <= tolerance;
}

function isRealContent(
  body: string,
  status: number,
  contentType: string,
  file: SensitiveFile,
  baseline: SoftNotFoundBaseline | null
): boolean {
  // Must be a 200 response with actual content
  if (status !== 200 || body.length === 0) return false;

  // Filter out generic error pages masquerading as 200
  if (body.length < 50 && /not found|404|error|denied/i.test(body)) return false;

  const ct = (contentType || "").toLowerCase();
  const pathLooksNonHtml = NON_HTML_EXTENSIONS.test(file.path);

  // ── SPA shell detection ─────────────────────────────────────────────────
  // SPAs (Next.js, React, Vue, etc.) return the same HTML shell for ALL routes.
  // The shell often contains auth keywords (login, email, password) in bundled JS,
  // which causes false positives for admin panel / sensitive path checks.
  if (isSpaShell(body)) {
    // If it's an SPA and body is similar to the soft-404 baseline, it's just the shell
    if (baseline && isSimilarLength(body.length, baseline.bodyLength, 0.20)) {
      return false;
    }
    // Even without baseline, if the path expects HTML (admin panels, etc.),
    // an SPA shell is NOT a real admin panel — the auth check happens client-side
    if (file.expectsHtml && !pathLooksNonHtml) {
      return false;
    }
  }

  // ── Soft-404 detection ───────────────────────────────────────────────────
  if (baseline?.isSoft404) {
    // If the response is similar in length to the known fake-404 page, it's likely the same shell
    if (isSimilarLength(body.length, baseline.bodyLength, 0.15)) {
      // Only pass if we have a content pattern AND it matches
      if (!file.contentPattern || !file.contentPattern.test(body)) {
        return false;
      }
    }
  }

  // ── Non-HTML files that returned HTML ────────────────────────────────────
  if (pathLooksNonHtml) {
    // If Content-Type is text/html for a file that shouldn't be HTML, reject
    if (ct.includes("text/html")) return false;

    // If the body looks like an HTML page, reject (SPA shell returning 200 for all paths)
    if (isHtmlShell(body)) return false;
  }

  // ── HTML pages (admin panels, docs, etc.) ────────────────────────────────
  if (file.expectsHtml && baseline?.isSoft404) {
    // For HTML pages, check it's meaningfully different from the main/soft-404 page
    if (isSimilarLength(body.length, baseline.bodyLength, 0.10)) {
      return false;
    }
  }

  // ── Content pattern validation ───────────────────────────────────────────
  if (file.contentPattern && !file.contentPattern.test(body)) return false;

  return true;
}

/**
 * Detect whether the target looks like it uses PHP (by checking response headers/body).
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

export async function checkSensitiveFiles(url: string): Promise<Finding[]> {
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

    // If the fake path returns 200, the site uses soft-404s
    if (fakeResp.status === 200 && fakeResp.body.length > 0) {
      baseline = {
        bodyLength: fakeResp.body.length,
        bodySnippet: fakeResp.body.substring(0, 200),
        isSoft404: true,
      };
    } else {
      baseline = {
        bodyLength: fakeResp.body.length,
        bodySnippet: fakeResp.body.substring(0, 200),
        isSoft404: false,
      };
    }
  } catch {
    // If baseline fetch fails, proceed without soft-404 detection
  }

  // Decide which files to check
  const filesToCheck = phpDetected
    ? [...SENSITIVE_FILES, ...LEGACY_FILES]
    : [...SENSITIVE_FILES];

  const tasks = filesToCheck.map((file) => async () => {
    try {
      const resp = await safeFetch(`${baseUrl}${file.path}`, {
        redirect: "manual",
      });
      if (resp.status === 200) {
        const body = await resp.text();
        const contentType = resp.headers.get("content-type") || "";
        if (isRealContent(body, resp.status, contentType, file, baseline)) {
          findings.push(
            makeFinding({
              severity: file.severity,
              category: "Sensitive File Discovery",
              title: `Sensitive file accessible: ${file.path}`,
              description: `${file.desc} is publicly accessible at ${file.path}. This may expose sensitive configuration, credentials, source code, or internal information.`,
              evidence: `GET ${file.path} returned HTTP ${resp.status} (${body.length} bytes). Preview: ${body.substring(0, 200)}`,
              remediation: `Restrict access to ${file.path} by configuring the web server to deny requests to this path. Remove sensitive files from the web root.`,
              cwe_id: "CWE-538",
            })
          );
        }
      }
    } catch {
      // Timeout or connection error, skip
    }
  });

  await runWithConcurrency(tasks, 10);
  return findings;
}

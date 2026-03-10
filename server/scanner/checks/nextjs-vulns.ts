import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

/**
 * Extract the Next.js BUILD_ID from page HTML by inspecting __NEXT_DATA__
 * or _next/static/ references.
 */
function extractBuildId(html: string): string | null {
  // Try __NEXT_DATA__ script tag
  const nextDataMatch = html.match(/<script\s+id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/i);
  if (nextDataMatch) {
    try {
      const data = JSON.parse(nextDataMatch[1]);
      if (data.buildId) return data.buildId;
    } catch {
      // malformed JSON
    }
  }
  // Try _next/static/BUILD_ID references
  const staticMatch = html.match(/\/_next\/static\/([a-zA-Z0-9_-]{10,})\//);
  if (staticMatch) return staticMatch[1];
  return null;
}

/**
 * Extract __NEXT_DATA__ JSON payload from page HTML.
 */
function extractNextData(html: string): Record<string, any> | null {
  const match = html.match(/<script\s+id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/i);
  if (!match) return null;
  try {
    return JSON.parse(match[1]);
  } catch {
    return null;
  }
}

/**
 * Extract all script src URLs from HTML.
 */
function extractScriptUrls(html: string, baseUrl: string): string[] {
  const urls: string[] = [];
  const regex = /src=["']([^"']*\.js)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(html)) !== null) {
    try {
      urls.push(new URL(m[1], baseUrl).href);
    } catch {
      // skip invalid URLs
    }
  }
  return urls;
}

const SENSITIVE_ENV_PATTERNS = [
  /api[_-]?key/i,
  /secret/i,
  /password/i,
  /token/i,
  /private/i,
  /credential/i,
  /aws/i,
  /stripe/i,
  /database/i,
  /db_/i,
  /mongo/i,
  /redis/i,
  /smtp/i,
  /mail/i,
  /auth/i,
];

export async function checkModernFrameworks(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const baseUrl = url.replace(/\/$/, "");

  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const buildId = extractBuildId(html);
  const nextData = extractNextData(html);
  const scriptUrls = extractScriptUrls(html, baseUrl);

  const checks: (() => Promise<void>)[] = [];

  // ── Next.js Data Exposure ──
  if (buildId) {
    const dataRoutes = ["/index", "/about", "/dashboard", "/admin", "/profile", "/settings", "/users"];
    for (const route of dataRoutes) {
      checks.push(async () => {
        try {
          const dataUrl = `${baseUrl}/_next/data/${buildId}${route}.json`;
          const resp = await safeFetch(dataUrl, { redirect: "manual" });
          if (resp.status === 200) {
            const body = await resp.text();
            if (body.length > 2 && body.startsWith("{")) {
              findings.push(
                makeFinding({
                  severity: "MEDIUM",
                  category: "Modern Framework Security",
                  title: `Next.js data route accessible: /_next/data/${buildId}${route}.json`,
                  description:
                    "Next.js data routes are accessible without authentication. These JSON endpoints expose server-side props data that may contain sensitive information.",
                  evidence: `GET /_next/data/${buildId}${route}.json returned HTTP 200 (${body.length} bytes). Preview: ${body.substring(0, 300)}`,
                  remediation:
                    "Implement authentication middleware for sensitive pages. Use getServerSideProps with auth checks rather than exposing data routes publicly.",
                  cwe_id: "CWE-200",
                })
              );
            }
          }
        } catch {
          // skip
        }
      });
    }
  }

  // ── Source Maps Exposure ──
  const nextJsUrls = scriptUrls.filter((u) => u.includes("/_next/"));
  for (const jsUrl of nextJsUrls.slice(0, 5)) {
    checks.push(async () => {
      try {
        const mapUrl = `${jsUrl}.map`;
        const resp = await safeFetch(mapUrl, { redirect: "manual" });
        if (resp.status === 200) {
          const ct = resp.headers.get("content-type") || "";
          const body = await resp.text();
          if (body.length > 100 && (ct.includes("json") || body.startsWith("{"))) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Modern Framework Security",
                title: "JavaScript source maps accessible in production",
                description:
                  "Source map files are publicly accessible, allowing attackers to reconstruct the original source code, including comments, variable names, and application logic.",
                evidence: `GET ${mapUrl} returned HTTP 200 (${body.length} bytes). Content-Type: ${ct}`,
                remediation:
                  "Disable source map generation for production builds or restrict access to .map files via server configuration.",
                cwe_id: "CWE-540",
              })
            );
          }
        }
      } catch {
        // skip
      }
    });
  }

  // ── Server Actions Exposed ──
  checks.push(async () => {
    if (!html.includes("__next_action_id") && !html.includes("server action")) return;
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Modern Framework Security",
        title: "Next.js Server Actions detected",
        description:
          "The application uses Next.js Server Actions. If these actions are not properly authenticated, they could be invoked directly by attackers.",
        evidence: "HTML source contains __next_action_id references indicating server actions are in use.",
        remediation:
          "Ensure all server actions validate authentication and authorization before performing operations.",
        cwe_id: "CWE-284",
      })
    );
  });

  // ── Next.js Debug Mode ──
  checks.push(async () => {
    try {
      const resp = await safeFetch(baseUrl);
      const matchedPath = resp.headers.get("x-nextjs-matched-path");
      if (matchedPath) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Modern Framework Security",
            title: "Next.js debug header exposed (x-nextjs-matched-path)",
            description:
              "The x-nextjs-matched-path header is present, indicating debug/development mode or misconfigured routing that reveals internal route structure.",
            evidence: `x-nextjs-matched-path: ${matchedPath}`,
            remediation:
              "Ensure Next.js is running in production mode and remove debug headers from responses.",
            cwe_id: "CWE-200",
          })
        );
      }
    } catch {
      // skip
    }
  });

  // ── React DevTools / Development Mode ──
  checks.push(async () => {
    const hasDevtools = html.includes("__REACT_DEVTOOLS_GLOBAL_HOOK__");
    const hasDevReact = /react\.development(\.min)?\.js/i.test(html) || /react-dom\.development/i.test(html);
    if (hasDevReact) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "Modern Framework Security",
          title: "React development build detected in production",
          description:
            "The application serves the development build of React, which is slower, larger, and includes extra warnings and debugging information not intended for end users.",
          evidence: "HTML references react.development.js instead of react.production.min.js.",
          remediation:
            "Build the application with NODE_ENV=production to use the production React build.",
          cwe_id: "CWE-489",
        })
      );
    }
  });

  // ── Vercel Deployment Metadata ──
  const vercelPaths = [
    "/_vercel/insights/view",
    "/_vercel/speed-insights/script.js",
    "/_vercel/image",
  ];
  for (const vPath of vercelPaths) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${vPath}`, { redirect: "manual" });
        if (resp.status === 200) {
          findings.push(
            makeFinding({
              severity: "INFO",
              category: "Modern Framework Security",
              title: `Vercel deployment metadata accessible: ${vPath}`,
              description:
                "Vercel-specific deployment endpoints are accessible, confirming the hosting platform and potentially exposing analytics or deployment metadata.",
              evidence: `GET ${vPath} returned HTTP 200.`,
              remediation:
                "Review whether Vercel analytics endpoints need to be publicly accessible and restrict if not needed.",
              cwe_id: "CWE-200",
            })
          );
        }
      } catch {
        // skip
      }
    });
  }

  // ── Environment Variables Leak in __NEXT_DATA__ ──
  checks.push(async () => {
    if (!nextData) return;
    const jsonStr = JSON.stringify(nextData);
    const leakedKeys: string[] = [];
    for (const pattern of SENSITIVE_ENV_PATTERNS) {
      const keyMatches = jsonStr.match(new RegExp(`"(\\w*${pattern.source}\\w*)"\\s*:\\s*"[^"]{5,}"`, "gi"));
      if (keyMatches) {
        for (const km of keyMatches) {
          const keyName = km.match(/"([^"]+)"/)?.[1];
          if (keyName && !leakedKeys.includes(keyName)) {
            leakedKeys.push(keyName);
          }
        }
      }
    }
    if (leakedKeys.length > 0) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Modern Framework Security",
          title: "Potential sensitive data exposed in __NEXT_DATA__",
          description:
            "The __NEXT_DATA__ script tag contains keys that appear to be sensitive environment variables or secrets. These are sent to every client loading the page.",
          evidence: `Suspicious keys found in __NEXT_DATA__: ${leakedKeys.join(", ")}`,
          remediation:
            "Only include public environment variables (NEXT_PUBLIC_*) in client-side data. Move sensitive values to server-only code paths.",
          cwe_id: "CWE-200",
        })
      );
    }
  });

  // ── API Routes Without Auth ──
  const apiRoutes = ["/api/users", "/api/admin", "/api/config", "/api/health", "/api/debug", "/api/status"];
  for (const route of apiRoutes) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${route}`, { redirect: "manual" });
        if (resp.status === 200) {
          const body = await resp.text();
          if (body.length > 2 && (body.startsWith("{") || body.startsWith("["))) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Modern Framework Security",
                title: `API route accessible without authentication: ${route}`,
                description:
                  "An API route returned data without requiring authentication. If this endpoint contains sensitive information, it should be protected.",
                evidence: `GET ${route} returned HTTP 200 (${body.length} bytes). Preview: ${body.substring(0, 200)}`,
                remediation:
                  "Add authentication middleware to sensitive API routes. Verify which endpoints should be public.",
                cwe_id: "CWE-306",
              })
            );
          }
        }
      } catch {
        // skip
      }
    });
  }

  // ── SvelteKit Data Exposure ──
  checks.push(async () => {
    try {
      const resp = await safeFetch(`${baseUrl}/__data.json`, { redirect: "manual" });
      if (resp.status === 200) {
        const body = await resp.text();
        if (body.length > 2 && body.startsWith("{")) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Modern Framework Security",
              title: "SvelteKit data endpoint accessible: /__data.json",
              description:
                "The SvelteKit /__data.json endpoint is accessible and may expose server-side load function data without proper authorization checks.",
              evidence: `GET /__data.json returned HTTP 200 (${body.length} bytes). Preview: ${body.substring(0, 300)}`,
              remediation:
                "Implement authentication checks in SvelteKit load functions and hooks to protect sensitive data.",
              cwe_id: "CWE-200",
            })
          );
        }
      }
    } catch {
      // skip
    }
  });

  // ── Astro Directory Listing ──
  checks.push(async () => {
    try {
      const resp = await safeFetch(`${baseUrl}/_astro/`, { redirect: "manual" });
      if (resp.status === 200) {
        const body = await resp.text();
        if (/index of|directory listing|parent directory/i.test(body)) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Modern Framework Security",
              title: "Astro asset directory listing enabled: /_astro/",
              description:
                "Directory listing is enabled for the Astro static assets directory, potentially exposing all built asset filenames and structure.",
              evidence: `GET /_astro/ returned a directory listing page.`,
              remediation:
                "Disable directory listing on the web server for the /_astro/ path.",
              cwe_id: "CWE-548",
            })
          );
        }
      }
    } catch {
      // skip
    }
  });

  // ── Nuxt Data Exposure ──
  const nuxtPaths = ["/__nuxt_island/", "/_nuxt/builds/meta/"];
  for (const nPath of nuxtPaths) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${nPath}`, { redirect: "manual" });
        if (resp.status === 200) {
          const body = await resp.text();
          if (body.length > 10) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Modern Framework Security",
                title: `Nuxt internal path accessible: ${nPath}`,
                description:
                  "Nuxt.js internal endpoints are accessible, potentially exposing build metadata, island components, or server-side rendering data.",
                evidence: `GET ${nPath} returned HTTP 200 (${body.length} bytes). Preview: ${body.substring(0, 200)}`,
                remediation:
                  "Restrict access to Nuxt internal paths in production server configuration.",
                cwe_id: "CWE-200",
              })
            );
          }
        }
      } catch {
        // skip
      }
    });
  }

  // ── Vite Development Server Exposure ──
  const vitePaths = ["/@vite/client", "/@fs/", "/@id/"];
  for (const vPath of vitePaths) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${vPath}`, { redirect: "manual" });
        if (resp.status === 200) {
          const body = await resp.text();
          if (body.length > 50) {
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "Modern Framework Security",
                title: `Vite development server path accessible: ${vPath}`,
                description:
                  "Vite development server endpoints are accessible in production. The /@fs/ path can expose arbitrary files from the server filesystem.",
                evidence: `GET ${vPath} returned HTTP 200 (${body.length} bytes).`,
                remediation:
                  "Ensure Vite development server is not exposed to the public internet. Use vite build for production deployments.",
                cwe_id: "CWE-200",
              })
            );
          }
        }
      } catch {
        // skip
      }
    });
  }

  await runWithConcurrency(checks.map((fn) => () => fn()), 5);

  return findings;
}

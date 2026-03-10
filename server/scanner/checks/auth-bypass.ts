import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  runWithConcurrency,
} from "../utils";

const PROTECTED_PATHS = [
  "/admin", "/dashboard", "/settings", "/profile", "/account",
  "/manage", "/internal", "/panel", "/console",
  "/api/admin", "/api/users", "/api/settings",
];

interface ProtectedPage {
  path: string;
  status: number;
  bodyLength: number;
  body: string;
}

interface BypassAttempt {
  technique: string;
  detail: string;
  fetch: () => Promise<Response>;
}

function buildBypassAttempts(
  origin: string,
  path: string,
  protectedPage: ProtectedPage
): BypassAttempt[] {
  const attempts: BypassAttempt[] = [];
  const segment = path.replace(/^\//, "");

  // Path manipulation bypasses
  const pathVariants = [
    { label: "dot-slash prefix", url: `${origin}/./${segment}` },
    { label: "double-slash prefix", url: `${origin}//${segment}` },
    { label: "semicolon suffix", url: `${origin}/${segment};` },
    { label: "..;/ traversal", url: `${origin}/${segment}/..;/${segment}` },
    { label: "URL-encoded dot prefix", url: `${origin}/%2e/${segment}` },
    { label: "null byte suffix", url: `${origin}/${segment}%00` },
    { label: "case change (upper)", url: `${origin}/${segment.toUpperCase()}` },
    { label: ".json extension", url: `${origin}/${segment}.json` },
    { label: "trailing question mark", url: `${origin}/${segment}?` },
  ];

  for (const variant of pathVariants) {
    attempts.push({
      technique: "Path manipulation",
      detail: variant.label,
      fetch: () => safeFetch(variant.url),
    });
  }

  // Header injection bypasses
  const headerBypasses = [
    { header: "X-Original-URL", value: path },
    { header: "X-Rewrite-URL", value: path },
    { header: "X-Custom-IP-Authorization", value: "127.0.0.1" },
    { header: "X-Forwarded-For", value: "127.0.0.1" },
    { header: "X-Remote-IP", value: "127.0.0.1" },
    { header: "X-Originating-IP", value: "127.0.0.1" },
  ];

  for (const bypass of headerBypasses) {
    attempts.push({
      technique: "Header injection",
      detail: `${bypass.header}: ${bypass.value}`,
      fetch: () =>
        safeFetch(`${origin}${path}`, {
          headers: { [bypass.header]: bypass.value },
        }),
    });
  }

  // Method change bypasses (only if original was GET returning 403)
  if (protectedPage.status === 403) {
    for (const method of ["POST", "PUT", "PATCH"]) {
      attempts.push({
        technique: "Method change",
        detail: `${method} instead of GET`,
        fetch: () =>
          safeFetch(`${origin}${path}`, { method }),
      });
    }
  }

  return attempts;
}

export async function checkAuthBypass(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedPaths = new Set<string>();

  const baseUrl = new URL(url);
  const origin = baseUrl.origin;

  // Step 1: Discover protected pages (401/403)
  const protectedPages: ProtectedPage[] = [];

  const probeTasks = PROTECTED_PATHS.map((path) => async () => {
    try {
      const resp = await safeFetch(`${origin}${path}`);
      const body = await resp.text();
      if (resp.status === 401 || resp.status === 403) {
        protectedPages.push({
          path,
          status: resp.status,
          bodyLength: body.length,
          body: body.substring(0, 500),
        });
      }
    } catch {
      // Skip
    }
  });

  await runWithConcurrency(probeTasks, 5);

  if (protectedPages.length === 0) return findings;

  // Step 2: Try bypass techniques on each protected page
  const bypassTasks: (() => Promise<void>)[] = [];

  for (const protectedPage of protectedPages) {
    const attempts = buildBypassAttempts(origin, protectedPage.path, protectedPage);

    for (const attempt of attempts) {
      bypassTasks.push(async () => {
        if (reportedPaths.has(protectedPage.path)) return;

        try {
          const resp = await attempt.fetch();
          const body = await resp.text();

          // Check if bypass returned 200 with different content
          if (
            resp.status === 200 &&
            body.length > 0 &&
            body.length !== protectedPage.bodyLength &&
            // Ensure it's not just a generic error/redirect page
            body.length > 100
          ) {
            reportedPaths.add(protectedPage.path);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "Auth Bypass",
                title: `Authentication bypass on ${protectedPage.path} via ${attempt.technique}`,
                description: `The protected path ${protectedPage.path} (returns ${protectedPage.status}) can be accessed using ${attempt.technique}: ${attempt.detail}. The bypass returned HTTP 200 with ${body.length} bytes of content (original blocked response: ${protectedPage.bodyLength} bytes).`,
                evidence: `Original: ${protectedPage.status} (${protectedPage.bodyLength} bytes). Bypass via ${attempt.detail}: 200 (${body.length} bytes).`,
                remediation:
                  "Implement proper server-side authorization checks that cannot be bypassed by URL manipulation or header injection. Use middleware-based access control that normalizes paths before checking permissions. Do not rely on reverse proxy rules alone for authentication.",
                cwe_id: "CWE-288",
              })
            );
          } else if (
            resp.status !== protectedPage.status &&
            resp.status >= 200 &&
            resp.status < 400 &&
            resp.status !== 301 &&
            resp.status !== 302 &&
            resp.status !== 304
          ) {
            // Different response status (not redirect) could indicate partial bypass
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Auth Bypass",
                title: `Potential auth bypass on ${protectedPage.path} via ${attempt.technique}`,
                description: `The protected path ${protectedPage.path} (normally returns ${protectedPage.status}) returned a different status code (${resp.status}) when using ${attempt.technique}: ${attempt.detail}. This may indicate an inconsistent authorization enforcement.`,
                evidence: `Original: ${protectedPage.status}. With ${attempt.detail}: ${resp.status} (${body.length} bytes).`,
                remediation:
                  "Ensure consistent authorization enforcement across all request variations (path encoding, HTTP methods, custom headers). Normalize URL paths before authorization checks.",
                cwe_id: "CWE-288",
              })
            );
          }
        } catch {
          // Skip
        }
      });
    }
  }

  // Step 3: Check for alternate API versions
  for (const protectedPage of protectedPages) {
    const versionMatch = protectedPage.path.match(/\/api\/v(\d+)\/(.*)/);
    if (versionMatch) {
      const currentVersion = parseInt(versionMatch[1], 10);
      const resource = versionMatch[2];

      const altVersions = [currentVersion - 1, currentVersion + 1].filter(
        (v) => v > 0
      );
      for (const altVersion of altVersions) {
        bypassTasks.push(async () => {
          if (reportedPaths.has(protectedPage.path + ":version")) return;
          try {
            const altUrl = `${origin}/api/v${altVersion}/${resource}`;
            const resp = await safeFetch(altUrl);
            const body = await resp.text();

            if (resp.status === 200 && body.length > 100) {
              reportedPaths.add(protectedPage.path + ":version");
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "Auth Bypass",
                  title: `API version bypass: ${protectedPage.path} accessible via v${altVersion}`,
                  description: `The protected API endpoint ${protectedPage.path} (returns ${protectedPage.status}) is accessible via an alternate API version /api/v${altVersion}/${resource}. Older or newer API versions may lack the same authorization controls.`,
                  evidence: `${protectedPage.path}: ${protectedPage.status}. /api/v${altVersion}/${resource}: ${resp.status} (${body.length} bytes).`,
                  remediation:
                    "Apply consistent authorization controls across all API versions. Deprecate and disable old API versions. Use a centralized authorization layer.",
                  cwe_id: "CWE-288",
                })
              );
            }
          } catch {
            // Skip
          }
        });
      }
    }
  }

  await runWithConcurrency(bypassTasks, 5);
  return findings;
}

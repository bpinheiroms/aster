import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
} from "../utils";

const REDIRECT_PARAM_NAMES = new Set([
  "redirect",
  "url",
  "next",
  "return",
  "returnto",
  "goto",
  "redirect_uri",
  "continue",
  "dest",
  "destination",
  "rurl",
  "target",
  "view",
  "login_url",
  "callback",
]);

const EVIL_PAYLOADS = [
  "https://evil.com",
  "//evil.com",
  "https://evil.com/%2f..",
];

interface RedirectTarget {
  baseUrl: string;
  paramName: string;
}

function extractRedirectTargets(urls: string[]): RedirectTarget[] {
  const targets: RedirectTarget[] = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      for (const [name] of parsed.searchParams) {
        // Only test params that look like redirect params
        if (!REDIRECT_PARAM_NAMES.has(name.toLowerCase())) continue;
        const key = `${parsed.origin}${parsed.pathname}:${name}`;
        if (!seen.has(key)) {
          seen.add(key);
          targets.push({
            baseUrl: `${parsed.origin}${parsed.pathname}`,
            paramName: name,
          });
        }
      }
    } catch {
      // Skip
    }
  }
  return targets;
}

export async function checkOpenRedirect(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const foundRedirects: string[] = [];

  // Fetch the page and discover actual URLs with redirect-like params
  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const discoveredUrls = extractLinksWithParams(html, url);
  try {
    const parsed = new URL(url);
    if (parsed.search) discoveredUrls.push(url);
  } catch {
    // Skip
  }

  // Extract redirect-like params from discovered URLs
  const targets = extractRedirectTargets(discoveredUrls);

  // If no redirect params found in actual URLs, check if site has redirect behavior
  // by testing a few known redirect paths before testing synthetic params
  if (targets.length === 0) {
    const parsed = new URL(url);
    const basePath = `${parsed.origin}${parsed.pathname}`;
    const redirectPaths = ["/login", "/signin", "/auth", "/oauth"];
    let hasRedirectBehavior = false;

    for (const path of redirectPaths) {
      try {
        const testResp = await safeFetch(
          `${parsed.origin}${path}`,
          { redirect: "manual" }
        );
        if (testResp.status >= 300 && testResp.status < 400) {
          hasRedirectBehavior = true;
          // Also test these paths as targets
          for (const paramName of REDIRECT_PARAM_NAMES) {
            targets.push({
              baseUrl: `${parsed.origin}${path}`,
              paramName,
            });
          }
          break;
        }
      } catch {
        // Skip
      }
    }

    if (!hasRedirectBehavior) return findings;
  }

  const checks = targets.flatMap((target) =>
    EVIL_PAYLOADS.map(async (payload) => {
      try {
        const testUrl = `${target.baseUrl}?${target.paramName}=${encodeURIComponent(payload)}`;
        const resp = await safeFetch(testUrl, { redirect: "manual" });

        if (resp.status >= 300 && resp.status < 400) {
          const location = resp.headers.get("location") || "";
          if (
            location.includes("evil.com") ||
            location === payload
          ) {
            if (!foundRedirects.includes(target.paramName)) {
              foundRedirects.push(target.paramName);
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "Open Redirect",
                  title: `Open redirect via "${target.paramName}" parameter`,
                  description: `The application redirects to an attacker-controlled URL when the "${target.paramName}" parameter is set to an external domain. This can be used for phishing attacks.`,
                  evidence: `GET ${testUrl} -> HTTP ${resp.status} Location: ${location}`,
                  remediation:
                    "Validate redirect URLs against a whitelist of allowed destinations. Never redirect to user-supplied URLs without validation. Use relative paths for redirects.",
                  cwe_id: "CWE-601",
                })
              );
            }
          }
        }
      } catch {
        // Skip on error
      }
    })
  );

  await Promise.allSettled(checks);
  return findings;
}

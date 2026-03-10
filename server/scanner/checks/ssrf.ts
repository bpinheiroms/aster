import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const URL_LIKE_PARAMS = new Set([
  "url", "redirect", "fetch", "load", "src", "dest", "uri", "path",
  "page", "img", "link", "href", "callback", "endpoint", "proxy",
  "target", "domain", "feed", "host",
]);

const SSRF_PAYLOADS = [
  { label: "IPv4 localhost", value: "http://127.0.0.1" },
  { label: "localhost", value: "http://localhost" },
  { label: "IPv6 localhost", value: "http://[::1]" },
  { label: "0.0.0.0", value: "http://0.0.0.0" },
  { label: "AWS metadata", value: "http://169.254.169.254/latest/meta-data/" },
  { label: "GCP metadata", value: "http://metadata.google.internal/" },
  { label: "Decimal IP (127.0.0.1)", value: "http://2130706433" },
  { label: "Hex IP (127.0.0.1)", value: "http://0x7f000001" },
];

const INTERNAL_IP_PATTERNS = [
  /10\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
  /172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}/,
  /192\.168\.\d{1,3}\.\d{1,3}/,
  /127\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
];

const METADATA_INDICATORS = [
  /ami-id/i,
  /instance-id/i,
  /instance-type/i,
  /local-hostname/i,
  /public-hostname/i,
  /security-credentials/i,
  /computeMetadata/i,
  /\"project\"/i,
  /\"zone\"/i,
];

const BLOCKED_HOST_ERRORS = [
  /blocked/i,
  /not allowed/i,
  /forbidden.*internal/i,
  /denied.*localhost/i,
  /ssrf/i,
  /invalid.*url/i,
  /refused.*connect/i,
];

interface ParamTarget {
  baseUrl: string;
  paramName: string;
  originalValue: string;
}

function extractParamTargets(urls: string[]): ParamTarget[] {
  const targets: ParamTarget[] = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      for (const [name, value] of parsed.searchParams) {
        const key = `${parsed.origin}${parsed.pathname}:${name}`;
        if (!seen.has(key) && shouldTestParam(name, value)) {
          seen.add(key);
          targets.push({
            baseUrl: `${parsed.origin}${parsed.pathname}`,
            paramName: name,
            originalValue: value,
          });
        }
      }
    } catch {
      // Skip invalid URLs
    }
  }
  return targets;
}

function isUrlLikeParam(name: string, value: string): boolean {
  if (URL_LIKE_PARAMS.has(name.toLowerCase())) return true;
  // Check if the current value looks like a URL
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return /^https?:\/\//i.test(value) || /^\/\//i.test(value);
  }
}

function buildTestUrl(baseUrl: string, paramName: string, payload: string): string {
  const url = new URL(baseUrl);
  url.searchParams.set(paramName, payload);
  return url.href;
}

export async function checkSsrf(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedParams = new Set<string>();

  // Fetch the page
  let html = "";
  let originalSize = 0;
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
    originalSize = html.length;
  } catch {
    return findings;
  }

  // Check for SSRF indicators in existing page content (URL params that contain URLs)
  const discoveredUrls = extractLinksWithParams(html, url);
  try {
    const parsed = new URL(url);
    if (parsed.search) discoveredUrls.push(url);
  } catch {
    // Skip
  }

  const allTargets = extractParamTargets(discoveredUrls);

  // Filter to URL-like params and synthetic URL-like params
  const urlLikeTargets = allTargets.filter((t) =>
    isUrlLikeParam(t.paramName, t.originalValue)
  );

  // Also add synthetic URL-like params if none found
  if (urlLikeTargets.length === 0) {
    const baseUrl = new URL(url);
    const base = `${baseUrl.origin}${baseUrl.pathname}`;
    for (const paramName of ["url", "redirect", "fetch", "src", "path"]) {
      urlLikeTargets.push({
        baseUrl: base,
        paramName,
        originalValue: "",
      });
    }
  }

  if (urlLikeTargets.length === 0) return findings;

  // For each target, get a baseline response
  const tasks = urlLikeTargets.flatMap((target) => {
    const key = `${target.baseUrl}:${target.paramName}`;

    return SSRF_PAYLOADS.map((payload) => async () => {
      if (reportedParams.has(key)) return;

      try {
        // Get baseline if param has original value
        let baselineSize = originalSize;
        let baselineStatus = 200;
        if (target.originalValue) {
          try {
            const baselineUrl = buildTestUrl(target.baseUrl, target.paramName, target.originalValue);
            const baseResp = await safeFetch(baselineUrl);
            const baseBody = await baseResp.text();
            baselineSize = baseBody.length;
            baselineStatus = baseResp.status;
          } catch {
            // Use page size as baseline
          }
        }

        const testUrl = buildTestUrl(target.baseUrl, target.paramName, payload.value);
        const resp = await safeFetch(testUrl);
        const body = await resp.text();
        const respSize = body.length;

        // Detection: check for metadata indicators
        for (const indicator of METADATA_INDICATORS) {
          if (indicator.test(body)) {
            reportedParams.add(key);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "SSRF",
                title: `SSRF confirmed via "${target.paramName}" - cloud metadata accessed`,
                description: `The parameter "${target.paramName}" at ${target.baseUrl} returned cloud metadata content when injected with ${payload.label} (${payload.value}). This indicates the server is making requests to internal/cloud resources based on user input.`,
                evidence: `GET ${testUrl} returned metadata indicators in response (${respSize} bytes). Pattern matched: ${indicator.source}`,
                remediation:
                  "Validate and sanitize all user-supplied URLs. Use an allowlist of permitted domains/IPs. Block requests to internal networks (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and cloud metadata endpoints (169.254.169.254). Use IMDSv2 for AWS metadata.",
                cwe_id: "CWE-918",
              })
            );
            return;
          }
        }

        // Detection: check for internal IP patterns in response
        for (const ipPattern of INTERNAL_IP_PATTERNS) {
          if (ipPattern.test(body) && !ipPattern.test(html)) {
            reportedParams.add(key);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "SSRF",
                title: `SSRF confirmed via "${target.paramName}" - internal IP leaked`,
                description: `The parameter "${target.paramName}" at ${target.baseUrl} returned internal IP addresses when injected with ${payload.label}. This indicates the server can be tricked into accessing internal network resources.`,
                evidence: `GET ${testUrl} leaked internal IP addresses not present in the original response.`,
                remediation:
                  "Validate and sanitize all user-supplied URLs. Use an allowlist of permitted domains/IPs. Block requests to internal networks and cloud metadata endpoints.",
                cwe_id: "CWE-918",
              })
            );
            return;
          }
        }

        // Detection: check for blocked host error messages (indicates SSRF protection exists but param is being processed)
        for (const errPattern of BLOCKED_HOST_ERRORS) {
          if (errPattern.test(body) && !errPattern.test(html)) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "SSRF",
                title: `Suspected SSRF vector in "${target.paramName}" - internal request blocked`,
                description: `The parameter "${target.paramName}" at ${target.baseUrl} returned an error message suggesting the server attempted to fetch the SSRF payload but was blocked. This indicates server-side URL fetching with some protection, but bypass techniques may succeed.`,
                evidence: `GET ${testUrl} returned blocking error for ${payload.label}. Pattern: ${errPattern.source}`,
                remediation:
                  "Validate and sanitize all user-supplied URLs. Use an allowlist approach instead of a blocklist, as blocklists can be bypassed with IP encoding tricks, DNS rebinding, or redirect chains.",
                cwe_id: "CWE-918",
              })
            );
            return;
          }
        }

        // Detection: significant response size difference
        const sizeDiff = Math.abs(respSize - baselineSize);
        const sizeRatio = baselineSize > 0 ? sizeDiff / baselineSize : 0;
        if (
          sizeRatio > 0.3 &&
          sizeDiff > 200 &&
          resp.status !== baselineStatus &&
          resp.status >= 200 &&
          resp.status < 400
        ) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "SSRF",
              title: `Suspected SSRF via "${target.paramName}" - response anomaly with ${payload.label}`,
              description: `The parameter "${target.paramName}" at ${target.baseUrl} produced a significantly different response when injected with ${payload.label}. The response size changed by ${sizeDiff} bytes (${Math.round(sizeRatio * 100)}% difference) and status changed from ${baselineStatus} to ${resp.status}.`,
              evidence: `GET ${testUrl} - baseline: ${baselineSize} bytes (status ${baselineStatus}), injected: ${respSize} bytes (status ${resp.status})`,
              remediation:
                "Validate and sanitize all user-supplied URLs. Use an allowlist of permitted domains/IPs. Block requests to internal networks and cloud metadata endpoints.",
              cwe_id: "CWE-918",
            })
          );
        }
      } catch {
        // Skip - network error
      }
    });
  });

  await runWithConcurrency(tasks, 5);
  return findings;
}

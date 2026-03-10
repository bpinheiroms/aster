import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

function hasCacheIndicators(resp: Response): { cached: boolean; evidence: string[] } {
  const indicators: string[] = [];

  const age = resp.headers.get("age");
  if (age && parseInt(age, 10) > 0) indicators.push(`Age: ${age}`);

  const xCache = resp.headers.get("x-cache");
  if (xCache && /hit/i.test(xCache)) indicators.push(`X-Cache: ${xCache}`);

  const cfCache = resp.headers.get("cf-cache-status");
  if (cfCache && /hit/i.test(cfCache)) indicators.push(`CF-Cache-Status: ${cfCache}`);

  const cacheControl = resp.headers.get("cache-control");
  if (cacheControl && /public|s-maxage|max-age/i.test(cacheControl) && !/no-store|no-cache|private/i.test(cacheControl)) {
    indicators.push(`Cache-Control: ${cacheControl}`);
  }

  const xCacheHits = resp.headers.get("x-cache-hits");
  if (xCacheHits && parseInt(xCacheHits, 10) > 0) indicators.push(`X-Cache-Hits: ${xCacheHits}`);

  const via = resp.headers.get("via");
  if (via) indicators.push(`Via: ${via}`);

  return { cached: indicators.length > 0, evidence: indicators };
}

export async function checkCachePoisoning(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Baseline request
  let baseResp: Response;
  let baseBody: string;
  try {
    baseResp = await safeFetch(url);
    baseBody = await baseResp.text();
  } catch {
    return findings;
  }

  const baseCache = hasCacheIndicators(baseResp);

  // Check Vary header
  const vary = baseResp.headers.get("vary");
  if (vary) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Cache Security",
        title: "Vary header present",
        description: `The Vary header specifies which request headers are used as cache keys: ${vary}. This helps prevent cache-based attacks.`,
        evidence: `Vary: ${vary}`,
        remediation: "Ensure Vary header includes all security-relevant headers.",
        cwe_id: "CWE-525",
      })
    );
  }

  // Web Cache Deception: try fetching url/nonexistent.css
  try {
    const deceptionUrl = url.endsWith("/")
      ? `${url}nonexistent-test.css`
      : `${url}/nonexistent-test.css`;
    const deceptionResp = await safeFetch(deceptionUrl);
    const deceptionBody = await deceptionResp.text();
    const deceptionCache = hasCacheIndicators(deceptionResp);

    // If the CSS URL returns similar content (not a 404) and has cache indicators
    if (
      deceptionResp.status === 200 &&
      deceptionBody.length > 100 &&
      Math.abs(deceptionBody.length - baseBody.length) < baseBody.length * 0.2 &&
      deceptionCache.cached
    ) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Cache Security",
          title: "Potential Web Cache Deception vulnerability",
          description:
            "Requesting a non-existent static file path returns the same dynamic content as the base page and the response is cached. An attacker could trick a victim into visiting a URL like /account/settings/evil.css, which would cache the victim's private page and allow the attacker to retrieve it.",
          evidence: `${deceptionUrl} returned status 200 with similar content (${deceptionBody.length} vs ${baseBody.length} bytes)\nCache indicators: ${deceptionCache.evidence.join(", ")}`,
          remediation:
            "Configure the cache to only cache responses with correct Content-Type headers. Use path-based cache rules that only cache known static file paths.",
          cwe_id: "CWE-525",
        })
      );
    }
  } catch {
    // ignore
  }

  // Cache Poisoning via Host/forwarding headers
  const poisonHeaders = [
    { header: "X-Forwarded-Host", value: "evil-cache-test.example.com" },
    { header: "X-Original-URL", value: "/evil-cache-test" },
    { header: "X-Rewrite-URL", value: "/evil-cache-test" },
    { header: "X-Forwarded-Scheme", value: "nothttps" },
  ];

  const poisonResults = await Promise.allSettled(
    poisonHeaders.map(async ({ header, value }) => {
      try {
        const resp = await safeFetch(url, {
          headers: { [header]: value },
        });
        const body = await resp.text();
        const cache = hasCacheIndicators(resp);

        // Check if the injected value appears in the response
        if (body.includes(value) && cache.cached) {
          return { header, value, cached: true, evidence: cache.evidence };
        }
        if (body.includes(value)) {
          return { header, value, cached: false, evidence: [] };
        }
        return null;
      } catch {
        return null;
      }
    })
  );

  for (const result of poisonResults) {
    if (result.status === "fulfilled" && result.value) {
      const { header, value, cached, evidence } = result.value;
      if (cached) {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "Cache Security",
            title: `Cache poisoning via ${header} header`,
            description: `The server reflects the value of the ${header} header in its response AND the response is cached. An attacker can poison the cache with malicious content that will be served to other users.`,
            evidence: `Header: ${header}: ${value}\nReflected in response: Yes\nCache indicators: ${evidence.join(", ")}`,
            remediation: `Ensure ${header} is included in cache keys (Vary header) or strip it at the CDN/reverse proxy level.`,
            cwe_id: "CWE-349",
          })
        );
      } else {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Cache Security",
            title: `${header} header reflected in response`,
            description: `The server reflects the ${header} header value in the response. While the response does not appear to be cached currently, this could become a cache poisoning vector if caching is enabled.`,
            evidence: `Header: ${header}: ${value} reflected in response body`,
            remediation: `Do not use unvalidated ${header} header values in responses. Sanitize or ignore these headers.`,
            cwe_id: "CWE-349",
          })
        );
      }
    }
  }

  // Check if cache stores responses with unkeyed headers
  if (baseCache.cached && !vary) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Cache Security",
        title: "Cached response without Vary header",
        description:
          "The response is cached but does not include a Vary header. This means the cache may serve the same response regardless of request headers, which could be exploited for cache poisoning.",
        evidence: `Cache indicators: ${baseCache.evidence.join(", ")}\nVary header: absent`,
        remediation:
          "Add a Vary header that includes security-relevant request headers (e.g., Origin, Accept-Encoding).",
        cwe_id: "CWE-525",
      })
    );
  }

  return findings;
}

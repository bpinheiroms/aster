import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkRateLimit(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const REQUEST_COUNT = 20;

  let got429 = false;
  let hasRateLimitHeaders = false;
  let rateLimitEvidence: string[] = [];

  // Send rapid requests in parallel
  const requests = Array.from({ length: REQUEST_COUNT }, (_, i) =>
    safeFetch(url).then((resp) => {
      if (resp.status === 429) {
        got429 = true;
        rateLimitEvidence.push(`Request ${i + 1}: HTTP 429 Too Many Requests`);
      }
      const rlHeaders = [
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "retry-after",
        "x-rate-limit-limit",
        "x-rate-limit-remaining",
      ];
      for (const h of rlHeaders) {
        const v = resp.headers.get(h);
        if (v) {
          hasRateLimitHeaders = true;
          rateLimitEvidence.push(`${h}: ${v}`);
        }
      }
      return resp.status;
    }).catch(() => null)
  );

  const results = await Promise.allSettled(requests);
  const successCount = results.filter(
    (r) => r.status === "fulfilled" && r.value !== null
  ).length;

  if (!got429 && !hasRateLimitHeaders && successCount >= 15) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Rate Limiting",
        title: "No rate limiting detected",
        description: `Sent ${REQUEST_COUNT} rapid requests and received ${successCount} successful responses with no rate limit headers or 429 status codes. The endpoint may be vulnerable to brute-force or denial-of-service attacks.`,
        evidence: `${successCount}/${REQUEST_COUNT} requests succeeded with no rate limiting indicators.`,
        remediation:
          "Implement rate limiting using a WAF, reverse proxy (e.g., nginx limit_req), or application-level middleware. Return 429 status codes and X-RateLimit-* headers.",
        cwe_id: "CWE-770",
      })
    );
  } else if (got429 || hasRateLimitHeaders) {
    const uniqueEvidence = [...new Set(rateLimitEvidence)];
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Rate Limiting",
        title: "Rate limiting is active",
        description: "The server implements rate limiting, which is good security practice.",
        evidence: uniqueEvidence.slice(0, 10).join("\n"),
        remediation: "No action needed. Ensure rate limits are appropriately configured.",
        cwe_id: "CWE-770",
      })
    );
  }

  return findings;
}

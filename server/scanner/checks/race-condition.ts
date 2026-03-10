import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractForms,
  runWithConcurrency,
} from "../utils";

const RACE_PRONE_PATTERNS = [
  { pattern: /coupon|discount|promo|voucher/i, desc: "coupon/discount endpoint" },
  { pattern: /like|vote|upvote|downvote|favorite/i, desc: "like/vote endpoint" },
  { pattern: /transfer|payment|pay|checkout|purchase|buy/i, desc: "transfer/payment endpoint" },
  { pattern: /register|signup|sign-up|create-account/i, desc: "registration endpoint" },
  { pattern: /redeem|claim|reward/i, desc: "redeem/claim endpoint" },
  { pattern: /withdraw|deposit/i, desc: "withdraw/deposit endpoint" },
];

const IDEMPOTENCY_HEADERS = [
  "idempotency-key",
  "x-idempotency-key",
  "x-request-id",
];

const IDEMPOTENCY_INPUT_PATTERNS = [
  /idempotency/i,
  /nonce/i,
  /request[_-]?id/i,
  /transaction[_-]?id/i,
  /unique[_-]?token/i,
];

export async function checkRaceCondition(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  // 1. Check for state-changing forms and anti-race-condition mechanisms
  const forms = extractForms(html, url);
  const postForms = forms.filter((f) => f.method === "POST");

  for (const form of postForms) {
    const hasIdempotencyInput = form.inputs.some((input) =>
      IDEMPOTENCY_INPUT_PATTERNS.some((p) => p.test(input.name))
    );

    // Check for CSRF tokens (which also help with race conditions if unique per request)
    const hasCsrfToken = form.inputs.some((input) =>
      /csrf|xsrf|token|_token/i.test(input.name)
    );

    // Check if the form action matches race-prone patterns
    const formUrl = form.action;
    for (const { pattern, desc } of RACE_PRONE_PATTERNS) {
      if (pattern.test(formUrl) || pattern.test(form.html)) {
        if (!hasIdempotencyInput) {
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Race Condition",
              title: `Missing idempotency protection on ${desc}`,
              description: `A POST form at ${formUrl} appears to be a ${desc} but lacks idempotency keys or unique nonce inputs. This endpoint may be vulnerable to race condition attacks where multiple simultaneous requests could be processed before state is updated.`,
              evidence: `POST form action: ${formUrl}. No idempotency-key, nonce, or unique token input found. ${hasCsrfToken ? "CSRF token present but may not prevent race conditions if reusable." : "No CSRF token either."}`,
              remediation:
                "Implement idempotency keys for state-changing operations. Use database-level locking (SELECT FOR UPDATE) or optimistic concurrency control. Add unique request identifiers that are validated server-side to prevent duplicate processing.",
              cwe_id: "CWE-362",
            })
          );
        }
        break;
      }
    }
  }

  // 2. Send 5 identical GET requests simultaneously to detect non-idempotent behavior
  const concurrentTask = async () => {
    try {
      const requests = Array.from({ length: 5 }, () =>
        safeFetch(url).then(async (r) => ({
          status: r.status,
          length: (await r.text()).length,
          headers: Object.fromEntries(r.headers.entries()),
        }))
      );

      const results = await Promise.all(requests);

      // Check if responses vary significantly
      const statuses = new Set(results.map((r) => r.status));
      const lengths = results.map((r) => r.length);
      const avgLength =
        lengths.reduce((a, b) => a + b, 0) / lengths.length;
      const maxDeviation = Math.max(
        ...lengths.map((l) => Math.abs(l - avgLength))
      );
      // Consider >10% deviation as significant
      const significantVariation =
        avgLength > 0 && maxDeviation / avgLength > 0.1;

      if (statuses.size > 1 || significantVariation) {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "Race Condition",
            title: "Non-deterministic responses to concurrent identical requests",
            description: `Sending 5 identical GET requests simultaneously to ${url} produced varying responses. This may indicate race conditions, non-idempotent behavior, or dynamic content. Status codes: ${Array.from(statuses).join(", ")}. Response size variation: ${maxDeviation} bytes (${avgLength > 0 ? ((maxDeviation / avgLength) * 100).toFixed(1) : 0}% deviation).`,
            evidence: `5 concurrent GET requests to ${url}. Statuses: [${results.map((r) => r.status).join(", ")}]. Sizes: [${lengths.join(", ")}].`,
            remediation:
              "Investigate why concurrent identical requests produce different responses. If this endpoint modifies state, ensure proper locking and idempotency mechanisms are in place.",
            cwe_id: "CWE-362",
          })
        );
      }

      // Check for idempotency headers in response
      const hasIdempotencyHeader = results.some((r) =>
        IDEMPOTENCY_HEADERS.some(
          (h) => r.headers[h] !== undefined
        )
      );
      if (hasIdempotencyHeader) {
        // Good practice detected, no finding needed
      }
    } catch {
      // Skip
    }
  };

  // 3. Check discovered endpoints for race-prone patterns
  const linkRegex = /href=["']([^"']+)["']/gi;
  let linkMatch: RegExpExecArray | null;
  const checkedEndpoints = new Set<string>();

  while ((linkMatch = linkRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(linkMatch[1], url).href;
      if (new URL(resolved).origin === new URL(url).origin) {
        for (const { pattern, desc } of RACE_PRONE_PATTERNS) {
          if (pattern.test(resolved) && !checkedEndpoints.has(resolved)) {
            checkedEndpoints.add(resolved);
            findings.push(
              makeFinding({
                severity: "INFO",
                category: "Race Condition",
                title: `Potential race-prone endpoint discovered: ${desc}`,
                description: `The endpoint ${resolved} matches a pattern commonly associated with race condition vulnerabilities (${desc}). State-changing operations at this endpoint should be protected against concurrent request abuse.`,
                evidence: `Discovered endpoint: ${resolved} matches pattern for ${desc}.`,
                remediation:
                  "Implement idempotency keys, database-level locking, or optimistic concurrency control for this endpoint. Use mutex locks or atomic operations for critical sections.",
                cwe_id: "CWE-362",
              })
            );
          }
        }
      }
    } catch {
      // Skip invalid URLs
    }
  }

  await concurrentTask();

  return findings;
}

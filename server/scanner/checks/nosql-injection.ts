import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  extractForms,
  shouldTestParam,
  runWithConcurrency,
} from "../utils";

const MONGO_ERROR_PATTERNS = [
  /MongoError/i,
  /MongoDB/i,
  /E11000\s+duplicate/i,
  /ObjectId\(/i,
  /BSONTypeError/i,
  /CastError.*ObjectId/i,
  /mongoose/i,
  /BSON/i,
  /UnhandledPromiseRejection.*Mongo/i,
];

const URL_PAYLOADS = [
  { suffix: "[$ne]=1", name: "$ne operator" },
  { suffix: "[$gt]=", name: "$gt operator" },
  { suffix: "[$regex]=.*", name: "$regex operator" },
  { suffix: "[$exists]=true", name: "$exists operator" },
];

export async function checkNosqlInjection(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Fetch the page to discover links and forms
  let html: string;
  let baseResp: Response;
  try {
    baseResp = await safeFetch(url);
    html = await baseResp.text();
  } catch {
    return findings;
  }

  // Check if there are signs this is a Node.js/MongoDB app
  const isLikelyMongo =
    /mongodb|mongoose|express|node/i.test(html) ||
    (baseResp.headers.get("x-powered-by") ?? "").toLowerCase().includes("express");

  // Collect testable URLs
  const links = extractLinksWithParams(html, url);
  const forms = extractForms(html, url);

  // Test URL parameters for NoSQL injection
  const paramTasks: (() => Promise<Finding | null>)[] = [];

  for (const link of links.slice(0, 5)) {
    const parsed = new URL(link);
    for (const [name, value] of parsed.searchParams) {
      if (!shouldTestParam(name, value)) continue;

      for (const payload of URL_PAYLOADS) {
        paramTasks.push(async () => {
          try {
            const testUrl = new URL(link);
            // Replace the param with the NoSQL payload
            testUrl.searchParams.delete(name);
            const injectedUrl = testUrl.toString() + `${testUrl.search ? "&" : "?"}${name}${payload.suffix}`;

            const resp = await safeFetch(injectedUrl);
            const body = await resp.text();

            // Check for MongoDB error messages
            for (const pattern of MONGO_ERROR_PATTERNS) {
              if (pattern.test(body)) {
                return makeFinding({
                  severity: "HIGH",
                  category: "NoSQL Injection",
                  title: `MongoDB error triggered via ${payload.name} on parameter '${name}'`,
                  description: `Sending a NoSQL injection payload (${payload.name}) in the '${name}' parameter triggered a MongoDB error, indicating potential NoSQL injection vulnerability.`,
                  evidence: `URL: ${injectedUrl.substring(0, 200)}\nError pattern matched: ${pattern.source}`,
                  remediation:
                    "Validate and sanitize all user input. Use parameterized queries. Avoid passing raw user input to MongoDB query operators.",
                  cwe_id: "CWE-943",
                });
              }
            }

            return null;
          } catch {
            return null;
          }
        });
      }
      break; // Only test first testable param per link
    }
  }

  // Test forms for NoSQL injection
  for (const form of forms.slice(0, 3)) {
    if (form.method !== "POST") continue;

    // Test with JSON body if it looks like an API endpoint
    paramTasks.push(async () => {
      try {
        const jsonPayload = JSON.stringify({ username: { $gt: "" }, password: { $gt: "" } });
        const resp = await safeFetch(form.action, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: jsonPayload,
        });
        const body = await resp.text();

        // If we get a 200 with auth-looking response, it could be a bypass
        if (resp.status === 200 && /token|session|jwt|auth|logged|welcome|dashboard/i.test(body)) {
          return makeFinding({
            severity: "CRITICAL",
            category: "NoSQL Injection",
            title: "Potential NoSQL authentication bypass",
            description: `Sending MongoDB operators as credentials to the login form at ${form.action} returned a success-like response. This may indicate a NoSQL injection authentication bypass.`,
            evidence: `POST ${form.action} with JSON: ${jsonPayload}\nStatus: ${resp.status}`,
            remediation:
              "Never pass raw user input to database queries. Validate input types strictly. Use an ORM with input validation.",
            cwe_id: "CWE-943",
          });
        }

        for (const pattern of MONGO_ERROR_PATTERNS) {
          if (pattern.test(body)) {
            return makeFinding({
              severity: "HIGH",
              category: "NoSQL Injection",
              title: "MongoDB error via JSON POST body",
              description: `Sending NoSQL operators in a JSON POST body triggered a MongoDB error at ${form.action}.`,
              evidence: `POST ${form.action}\nPayload: ${jsonPayload}\nError: ${pattern.source}`,
              remediation:
                "Validate and sanitize all JSON input. Reject objects where strings are expected.",
              cwe_id: "CWE-943",
            });
          }
        }

        return null;
      } catch {
        return null;
      }
    });
  }

  // Test the page URL itself with NoSQL payloads if it has a path like /api/users/ID
  const pathSegments = new URL(url).pathname.split("/").filter(Boolean);
  if (pathSegments.length >= 2) {
    const lastSegment = pathSegments[pathSegments.length - 1];
    // If the last segment looks like an ID
    if (/^[a-f0-9]{24}$/i.test(lastSegment) || /^\d+$/.test(lastSegment)) {
      paramTasks.push(async () => {
        try {
          const testUrl = url.replace(lastSegment, lastSegment + "[$ne]=1");
          const resp = await safeFetch(testUrl);
          const body = await resp.text();
          for (const pattern of MONGO_ERROR_PATTERNS) {
            if (pattern.test(body)) {
              return makeFinding({
                severity: "HIGH",
                category: "NoSQL Injection",
                title: "MongoDB error triggered via path parameter injection",
                description: `Injecting a NoSQL operator into the URL path parameter triggered a MongoDB error.`,
                evidence: `URL: ${testUrl.substring(0, 200)}\nError: ${pattern.source}`,
                remediation: "Validate path parameters strictly. Reject non-expected formats.",
                cwe_id: "CWE-943",
              });
            }
          }
          return null;
        } catch {
          return null;
        }
      });
    }
  }

  // Run all tests with concurrency
  const results = await runWithConcurrency(paramTasks, 5);

  const seenTitles = new Set<string>();
  for (const r of results) {
    if (r.status === "fulfilled" && r.value) {
      if (!seenTitles.has(r.value.title)) {
        seenTitles.add(r.value.title);
        findings.push(r.value);
      }
    }
  }

  // General indicator if Express app without input validation
  if (isLikelyMongo && findings.length === 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "NoSQL Injection",
        title: "Application appears to use MongoDB/Express",
        description:
          "The application appears to use Express/Node.js, which commonly pairs with MongoDB. Ensure all query inputs are properly validated.",
        evidence: `X-Powered-By: ${baseResp.headers.get("x-powered-by") ?? "N/A"}`,
        remediation:
          "Use input validation libraries (e.g., express-mongo-sanitize) to strip MongoDB operators from user input.",
        cwe_id: "CWE-943",
      })
    );
  }

  return findings;
}

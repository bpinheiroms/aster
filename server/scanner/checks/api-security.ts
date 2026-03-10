import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

const PII_FIELDS = [
  "email", "password", "passwd", "ssn", "social_security",
  "phone", "phone_number", "address", "credit_card", "card_number",
  "token", "secret", "api_key", "apikey", "access_token",
  "refresh_token", "private_key", "date_of_birth", "dob",
];

const GRAPHQL_PATHS = ["/graphql", "/gql", "/api/graphql", "/graphql/v1", "/query"];

const API_PATHS = [
  "/api/users", "/api/admin", "/api/config", "/api/me",
  "/api/profile", "/api/account", "/api/settings",
  "/api/data", "/api/export", "/api/search",
];

const HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"];

export async function checkApiSecurity(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const baseUrl = url.replace(/\/$/, "");

  const checks: (() => Promise<void>)[] = [];

  // ── GraphQL Introspection ──
  for (const gqlPath of GRAPHQL_PATHS) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${gqlPath}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ query: "{__schema{types{name}}}" }),
        });
        if (resp.status === 200) {
          const body = await resp.text();
          if (body.includes("__schema") && body.includes("types")) {
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "API Security",
                title: `GraphQL introspection enabled at ${gqlPath}`,
                description:
                  "GraphQL introspection is enabled, allowing attackers to discover the entire API schema including all types, fields, queries, and mutations. This reveals the full attack surface of the API.",
                evidence: `POST ${gqlPath} with introspection query returned schema data. Preview: ${body.substring(0, 300)}`,
                remediation:
                  "Disable GraphQL introspection in production by setting introspection: false in your GraphQL server configuration.",
                cwe_id: "CWE-200",
              })
            );
          }
        }
        // Also try GET-based introspection
        const getResp = await safeFetch(
          `${baseUrl}${gqlPath}?query=${encodeURIComponent("{__schema{types{name}}}")}`,
          { redirect: "manual" }
        );
        if (getResp.status === 200) {
          const body = await getResp.text();
          if (body.includes("__schema") && body.includes("types") && !findings.some((f) => f.title.includes(gqlPath))) {
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "API Security",
                title: `GraphQL introspection enabled via GET at ${gqlPath}`,
                description:
                  "GraphQL introspection is enabled via GET requests, allowing attackers to discover the entire API schema.",
                evidence: `GET ${gqlPath}?query=... returned schema data. Preview: ${body.substring(0, 300)}`,
                remediation:
                  "Disable GraphQL introspection in production. Additionally, consider disabling GET-based queries to reduce attack surface.",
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

  // ── Excessive Data Exposure (PII in API responses) ──
  for (const apiPath of API_PATHS) {
    checks.push(async () => {
      try {
        const resp = await safeFetch(`${baseUrl}${apiPath}`, { redirect: "manual" });
        if (resp.status === 200) {
          const body = await resp.text();
          if (!body.startsWith("{") && !body.startsWith("[")) return;

          const bodyLower = body.toLowerCase();
          const foundPii = PII_FIELDS.filter((field) => bodyLower.includes(`"${field}"`));
          if (foundPii.length >= 2) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "API Security",
                title: `Excessive data exposure at ${apiPath}`,
                description:
                  "The API endpoint returns responses containing multiple PII or sensitive fields. APIs should only return the minimum data needed by the client.",
                evidence: `GET ${apiPath} returned JSON containing sensitive fields: ${foundPii.join(", ")}. Response size: ${body.length} bytes.`,
                remediation:
                  "Implement response filtering to only return necessary fields. Use DTOs or serializers to control API output.",
                cwe_id: "CWE-213",
              })
            );
          }
        }
      } catch {
        // skip
      }
    });
  }

  // ── API Versioning (old versions accessible) ──
  checks.push(async () => {
    const versionsFound: string[] = [];
    for (let v = 1; v <= 4; v++) {
      try {
        const resp = await safeFetch(`${baseUrl}/api/v${v}`, { redirect: "manual" });
        if (resp.status === 200 || resp.status === 301 || resp.status === 302) {
          versionsFound.push(`v${v} (HTTP ${resp.status})`);
        }
      } catch {
        // skip
      }
    }
    if (versionsFound.length >= 2) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "API Security",
          title: "Multiple API versions accessible",
          description:
            "Multiple API versions are accessible. Older API versions may lack security fixes, input validation, or rate limiting present in newer versions.",
          evidence: `Accessible API versions: ${versionsFound.join(", ")}`,
          remediation:
            "Deprecate and remove old API versions. If backwards compatibility is needed, ensure all versions have consistent security controls.",
          cwe_id: "CWE-1059",
        })
      );
    }
  });

  // ── CORS on API Endpoints ──
  checks.push(async () => {
    const apiEndpoints = ["/api", "/api/v1", "/graphql"];
    for (const ep of apiEndpoints) {
      try {
        const resp = await safeFetch(`${baseUrl}${ep}`, {
          method: "OPTIONS",
          headers: {
            Origin: "https://evil-attacker.com",
            "Access-Control-Request-Method": "POST",
          },
          redirect: "manual",
        });
        const acao = resp.headers.get("access-control-allow-origin");
        const acac = resp.headers.get("access-control-allow-credentials");
        if (acao === "*" || acao === "https://evil-attacker.com") {
          const withCreds = acac === "true";
          findings.push(
            makeFinding({
              severity: withCreds ? "HIGH" : "MEDIUM",
              category: "API Security",
              title: `Permissive CORS policy on API endpoint: ${ep}`,
              description: withCreds
                ? "The API endpoint reflects arbitrary origins with credentials allowed, enabling cross-site data theft."
                : "The API endpoint allows requests from any origin, which may expose API data to unauthorized websites.",
              evidence: `OPTIONS ${ep} with Origin: https://evil-attacker.com returned Access-Control-Allow-Origin: ${acao}${withCreds ? ", Access-Control-Allow-Credentials: true" : ""}`,
              remediation:
                "Restrict CORS to trusted origins only. Never use wildcard (*) with credentials. Validate the Origin header against an allowlist.",
              cwe_id: "CWE-942",
            })
          );
        }
      } catch {
        // skip
      }
    }
  });

  // ── JSON Error Messages (verbose errors from malformed input) ──
  checks.push(async () => {
    const postEndpoints = ["/api/login", "/api/auth", "/api/register", "/api/data", "/api/graphql"];
    for (const ep of postEndpoints) {
      try {
        const resp = await safeFetch(`${baseUrl}${ep}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{invalid-json!!!}",
        });
        const body = await resp.text();
        const verbosePatterns = [
          /stack.*trace/i,
          /at\s+\w+\s+\(/,
          /SyntaxError/,
          /Unexpected token/,
          /JSON\.parse/,
          /Internal Server Error.*detail/i,
          /TypeError/,
          /ReferenceError/,
          /file\s*:.*\.(?:js|ts|py|rb)/i,
        ];
        for (const pattern of verbosePatterns) {
          if (pattern.test(body)) {
            findings.push(
              makeFinding({
                severity: "LOW",
                category: "API Security",
                title: `Verbose error message from API endpoint: ${ep}`,
                description:
                  "Sending malformed JSON to the API endpoint produces detailed error messages that reveal implementation details such as stack traces, file paths, or framework internals.",
                evidence: `POST ${ep} with malformed JSON returned verbose error. Pattern matched: ${pattern.source}. Preview: ${body.substring(0, 300)}`,
                remediation:
                  "Return generic error messages to clients in production. Log detailed errors server-side only.",
                cwe_id: "CWE-209",
              })
            );
            break; // one finding per endpoint is enough
          }
        }
      } catch {
        // skip
      }
    }
  });

  // ── HTTP Verb Tampering on API ──
  checks.push(async () => {
    const testEndpoints = ["/api", "/api/users", "/api/admin"];
    for (const ep of testEndpoints) {
      try {
        // First, check if GET is blocked (401/403)
        const getResp = await safeFetch(`${baseUrl}${ep}`, {
          method: "GET",
          redirect: "manual",
        });
        if (getResp.status === 401 || getResp.status === 403) {
          // Now try other methods to see if they bypass auth
          for (const method of ["PUT", "PATCH", "DELETE"]) {
            try {
              const altResp = await safeFetch(`${baseUrl}${ep}`, {
                method,
                redirect: "manual",
              });
              if (altResp.status === 200) {
                findings.push(
                  makeFinding({
                    severity: "HIGH",
                    category: "API Security",
                    title: `HTTP verb tampering bypasses auth on ${ep}`,
                    description:
                      `The endpoint ${ep} returns 401/403 for GET requests but returns 200 for ${method} requests, suggesting that authentication checks may not apply to all HTTP methods.`,
                    evidence: `GET ${ep} returned HTTP ${getResp.status}, but ${method} ${ep} returned HTTP ${altResp.status}.`,
                    remediation:
                      "Apply authentication and authorization checks uniformly across all HTTP methods, not just GET.",
                    cwe_id: "CWE-287",
                  })
                );
                break; // one finding per endpoint
              }
            } catch {
              // skip
            }
          }
        }
      } catch {
        // skip
      }
    }
  });

  await runWithConcurrency(checks.map((fn) => () => fn()), 5);

  return findings;
}

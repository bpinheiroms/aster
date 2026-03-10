import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
} from "../utils";

const EXTRA_FIELDS = [
  { field: "role", value: "admin" },
  { field: "isAdmin", value: true },
  { field: "price", value: 0 },
  { field: "is_verified", value: true },
  { field: "email_confirmed", value: true },
  { field: "permissions", value: ["*"] },
];

const SENSITIVE_FIELDS = [
  "password",
  "password_hash",
  "secret",
  "token",
  "ssn",
  "credit_card",
  "credit_card_number",
  "card_number",
  "cvv",
  "secret_key",
  "api_key",
  "private_key",
  "access_token",
  "refresh_token",
];

const API_PATH_PATTERNS = [
  /\/api\//i,
  /\/v[0-9]+\//i,
  /\/rest\//i,
  /\/graphql/i,
];

function extractApiEndpoints(html: string, baseUrl: string): string[] {
  const endpoints = new Set<string>();

  // Extract from links
  const linkUrls = extractLinksWithParams(html, baseUrl);
  for (const u of linkUrls) {
    if (API_PATH_PATTERNS.some((p) => p.test(u))) {
      endpoints.add(u.split("?")[0]);
    }
  }

  // Extract from fetch/axios calls in JS
  const fetchRegex =
    /(?:fetch|axios\.(?:get|post|put|patch|delete)|\.request)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
  let match: RegExpExecArray | null;
  while ((match = fetchRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1], baseUrl).href;
      if (new URL(resolved).origin === new URL(baseUrl).origin) {
        endpoints.add(resolved.split("?")[0]);
      }
    } catch {
      // Skip invalid URLs
    }
  }

  // Also extract from href/src that look like API paths
  const hrefRegex = /(?:href|src|action)=["']([^"']+)["']/gi;
  while ((match = hrefRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1], baseUrl).href;
      if (
        new URL(resolved).origin === new URL(baseUrl).origin &&
        API_PATH_PATTERNS.some((p) => p.test(resolved))
      ) {
        endpoints.add(resolved.split("?")[0]);
      }
    } catch {
      // Skip
    }
  }

  return Array.from(endpoints);
}

export async function checkMassAssignment(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const apiEndpoints = extractApiEndpoints(html, url);
  const reportedEndpoints = new Set<string>();

  // Test each API endpoint
  const tasks = apiEndpoints.slice(0, 10).map((endpoint) => async () => {
    try {
      // 1. Send OPTIONS to discover allowed methods
      const optionsResp = await safeFetch(endpoint, { method: "OPTIONS" });
      const allowHeader =
        optionsResp.headers.get("allow") ||
        optionsResp.headers.get("access-control-allow-methods") ||
        "";
      const allowedMethods = allowHeader.toUpperCase();

      const hasWriteMethod =
        allowedMethods.includes("POST") ||
        allowedMethods.includes("PUT") ||
        allowedMethods.includes("PATCH");

      if (!hasWriteMethod && allowHeader) return;

      // 2. Try GET first to see normal response shape
      const getResp = await safeFetch(endpoint, {
        headers: { Accept: "application/json" },
      });
      const contentType = getResp.headers.get("content-type") || "";
      if (!contentType.includes("json")) return;

      let getBody: any;
      try {
        getBody = await getResp.json();
      } catch {
        return;
      }

      // 3. Check for excessive data exposure in GET response
      if (typeof getBody === "object" && getBody !== null) {
        const responseStr = JSON.stringify(getBody).toLowerCase();
        const exposedFields = SENSITIVE_FIELDS.filter((f) =>
          responseStr.includes(`"${f}"`)
        );

        if (exposedFields.length > 0 && !reportedEndpoints.has(`pii:${endpoint}`)) {
          reportedEndpoints.add(`pii:${endpoint}`);
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Mass Assignment",
              title: `Excessive data exposure at ${endpoint}`,
              description: `The API endpoint ${endpoint} returns sensitive fields in its response: ${exposedFields.join(", ")}. This may expose personally identifiable information (PII) or security credentials to unauthorized clients.`,
              evidence: `GET ${endpoint} response contains sensitive fields: ${exposedFields.join(", ")}.`,
              remediation:
                "Implement response filtering using serializers or DTOs. Only return fields that the client needs. Use allowlists for response fields rather than blocklists.",
              cwe_id: "CWE-915",
            })
          );
        }
      }

      // 4. Try sending extra fields via POST/PUT/PATCH
      const methodsToTry = ["POST", "PUT", "PATCH"].filter(
        (m) => !allowHeader || allowedMethods.includes(m)
      );

      for (const method of methodsToTry.slice(0, 1)) {
        const extraPayload: Record<string, any> = {};
        for (const { field, value } of EXTRA_FIELDS) {
          extraPayload[field] = value;
        }

        try {
          const writeResp = await safeFetch(endpoint, {
            method,
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify(extraPayload),
          });

          const writeStatus = writeResp.status;
          let writeBody: any;
          try {
            writeBody = await writeResp.json();
          } catch {
            writeBody = null;
          }

          if (writeStatus >= 200 && writeStatus < 300 && writeBody) {
            // Check if extra fields were echoed back
            const responseStr = JSON.stringify(writeBody);
            const echoedFields = EXTRA_FIELDS.filter(
              ({ field }) =>
                responseStr.includes(`"${field}"`) &&
                !(typeof getBody === "object" && JSON.stringify(getBody).includes(`"${field}"`))
            );

            if (
              echoedFields.length > 0 &&
              !reportedEndpoints.has(`ma:${endpoint}`)
            ) {
              reportedEndpoints.add(`ma:${endpoint}`);
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "Mass Assignment",
                  title: `Potential mass assignment at ${endpoint}`,
                  description: `The API endpoint ${endpoint} accepted and echoed back extra fields that were not part of the original schema: ${echoedFields.map((f) => f.field).join(", ")}. This indicates the server may bind request parameters directly to internal objects without filtering.`,
                  evidence: `${method} ${endpoint} with body ${JSON.stringify(extraPayload)} returned ${writeStatus}. Echoed fields: ${echoedFields.map((f) => f.field).join(", ")}.`,
                  remediation:
                    "Use allowlists (strong parameters) to explicitly define which fields can be set by the client. Never bind request parameters directly to database models. Use separate DTOs for input and output.",
                  cwe_id: "CWE-915",
                })
              );
            }
          } else if (writeStatus === 400 && writeBody) {
            const bodyStr = JSON.stringify(writeBody).toLowerCase();
            if (
              bodyStr.includes("unknown field") ||
              bodyStr.includes("unexpected") ||
              bodyStr.includes("not allowed") ||
              bodyStr.includes("invalid field")
            ) {
              // Server properly rejects unknown fields - safe
            }
          }
        } catch {
          // Skip
        }
      }
    } catch {
      // Skip
    }
  });

  await runWithConcurrency(tasks, 3);

  return findings;
}

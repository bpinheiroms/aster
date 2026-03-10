import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
} from "../utils";

// Patterns to find API endpoints with IDs in HTML/JS
const API_WITH_ID_REGEX = /(?:\/api\/[a-z_-]+\/(\d+)|\/api\/[a-z_-]+\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))/gi;
const PATH_WITH_NUMERIC_ID = /(?:["'`])(\/(?:api\/)?[a-z_-]+\/(\d{1,10}))(?:["'`])/gi;
const PATH_WITH_UUID = /(?:["'`])(\/(?:api\/)?[a-z_-]+\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))(?:["'`])/gi;

// Common API list endpoints
const MASS_DATA_PATHS = [
  "/api/users",
  "/api/accounts",
  "/api/customers",
  "/api/orders",
  "/api/invoices",
  "/api/documents",
  "/api/profiles",
  "/api/transactions",
  "/api/messages",
  "/api/records",
];

interface EndpointWithId {
  basePath: string;     // e.g., /api/users
  originalId: string;   // e.g., "123"
  fullPath: string;     // e.g., /api/users/123
  idType: "numeric" | "uuid";
}

function extractEndpointsWithIds(html: string): EndpointWithId[] {
  const endpoints: EndpointWithId[] = [];
  const seen = new Set<string>();

  // Find numeric ID endpoints
  const numericRegex = new RegExp(PATH_WITH_NUMERIC_ID.source, "gi");
  let match: RegExpExecArray | null;
  while ((match = numericRegex.exec(html)) !== null) {
    const fullPath = match[1];
    const id = match[2];
    const basePath = fullPath.replace(`/${id}`, "");
    const key = `${basePath}:numeric`;
    if (!seen.has(key)) {
      seen.add(key);
      endpoints.push({ basePath, originalId: id, fullPath, idType: "numeric" });
    }
  }

  // Find UUID endpoints
  const uuidRegex = new RegExp(PATH_WITH_UUID.source, "gi");
  while ((match = uuidRegex.exec(html)) !== null) {
    const fullPath = match[1];
    const id = match[2];
    const basePath = fullPath.replace(`/${id}`, "");
    const key = `${basePath}:uuid`;
    if (!seen.has(key)) {
      seen.add(key);
      endpoints.push({ basePath, originalId: id, fullPath, idType: "uuid" });
    }
  }

  // Also check URL params for IDs
  const idParamRegex = /[?&](id|user_id|order_id|account_id|doc_id|item_id)=(\d+)/gi;
  while ((match = idParamRegex.exec(html)) !== null) {
    const paramName = match[1];
    const id = match[2];
    const key = `param:${paramName}:numeric`;
    if (!seen.has(key)) {
      seen.add(key);
      endpoints.push({
        basePath: `param:${paramName}`,
        originalId: id,
        fullPath: `?${paramName}=${id}`,
        idType: "numeric",
      });
    }
  }

  return endpoints;
}

function getAlternateIds(originalId: string, idType: "numeric" | "uuid"): string[] {
  if (idType === "numeric") {
    const num = parseInt(originalId, 10);
    const alternates: string[] = [];
    if (num > 1) alternates.push(String(num - 1));
    alternates.push(String(num + 1));
    if (num !== 1) alternates.push("1");
    if (num !== 0) alternates.push("0");
    alternates.push("99999");
    return alternates;
  }

  // For UUIDs, we can only try common patterns
  return [];
}

function isJsonObject(text: string): boolean {
  const trimmed = text.trim();
  return (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"));
}

function getJsonKeys(text: string): string[] {
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed) && parsed.length > 0 && typeof parsed[0] === "object") {
      return Object.keys(parsed[0]);
    }
    if (typeof parsed === "object" && parsed !== null) {
      return Object.keys(parsed);
    }
  } catch {
    // Not JSON
  }
  return [];
}

export async function checkIdor(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedEndpoints = new Set<string>();

  // Fetch the page
  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const baseUrl = new URL(url);
  const origin = baseUrl.origin;

  // Extract endpoints with IDs from HTML/JS
  const endpointsWithIds = extractEndpointsWithIds(html);

  // Also extract from discovered links
  const discoveredUrls = extractLinksWithParams(html, url);
  for (const discoveredUrl of discoveredUrls) {
    try {
      const parsed = new URL(discoveredUrl);
      for (const [name, value] of parsed.searchParams) {
        if (/^\d{1,10}$/.test(value) && /id$/i.test(name)) {
          endpointsWithIds.push({
            basePath: `${parsed.pathname}?${name}`,
            originalId: value,
            fullPath: `${parsed.pathname}?${name}=${value}`,
            idType: "numeric",
          });
        }
      }
    } catch {
      // Skip
    }
  }

  // Check for predictable ID patterns
  const numericIdEndpoints = endpointsWithIds.filter((e) => e.idType === "numeric");
  if (numericIdEndpoints.length > 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "IDOR",
        title: "Sequential numeric IDs detected in API endpoints",
        description: `The application at ${url} uses sequential numeric IDs in ${numericIdEndpoints.length} endpoint(s). Sequential IDs are predictable and make IDOR attacks easier to exploit compared to UUIDs or random identifiers.`,
        evidence: `Endpoints with numeric IDs: ${numericIdEndpoints.slice(0, 5).map((e) => e.fullPath).join(", ")}`,
        remediation:
          "Use UUIDs or random non-sequential identifiers instead of sequential numeric IDs. Implement proper authorization checks to verify the requesting user has access to the requested resource.",
        cwe_id: "CWE-639",
      })
    );
  }

  const tasks: (() => Promise<void>)[] = [];

  // Test IDOR on path-based endpoints
  for (const endpoint of endpointsWithIds) {
    if (endpoint.idType !== "numeric") continue;
    if (endpoint.basePath.startsWith("param:")) continue; // Handle separately

    const alternateIds = getAlternateIds(endpoint.originalId, endpoint.idType);
    if (alternateIds.length === 0) continue;

    tasks.push(async () => {
      if (reportedEndpoints.has(endpoint.basePath)) return;

      try {
        // Get original response
        const origUrl = `${origin}${endpoint.fullPath}`;
        const origResp = await safeFetch(origUrl);
        const origBody = await origResp.text();
        const origStatus = origResp.status;

        if (origStatus !== 200) return; // Only test accessible endpoints
        if (!isJsonObject(origBody)) return; // Focus on API endpoints returning JSON

        const origKeys = getJsonKeys(origBody);

        for (const altId of alternateIds) {
          if (reportedEndpoints.has(endpoint.basePath)) return;

          const altPath = `${endpoint.basePath}/${altId}`;
          const altUrl = `${origin}${altPath}`;
          const altResp = await safeFetch(altUrl);
          const altBody = await altResp.text();

          if (altResp.status !== 200) continue;
          if (!isJsonObject(altBody)) continue;

          const altKeys = getJsonKeys(altBody);

          // Check if responses have same structure but different data
          const sameStructure =
            origKeys.length > 0 &&
            altKeys.length > 0 &&
            origKeys.length === altKeys.length &&
            origKeys.every((k) => altKeys.includes(k));

          const differentData = altBody !== origBody;

          if (sameStructure && differentData) {
            reportedEndpoints.add(endpoint.basePath);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "IDOR",
                title: `IDOR confirmed: ${endpoint.basePath}/{id} returns different users' data`,
                description: `The API endpoint ${endpoint.basePath}/{id} at ${url} returns data for different resource IDs without apparent authorization checks. Accessing ${endpoint.fullPath} and ${altPath} returned responses with the same JSON structure but different data, confirming an IDOR vulnerability.`,
                evidence: `Original (id=${endpoint.originalId}): ${origBody.substring(0, 100)}... Alternate (id=${altId}): ${altBody.substring(0, 100)}... Same keys: [${origKeys.join(", ")}]`,
                remediation:
                  "Implement proper authorization checks on every resource access. Verify that the authenticated user owns or has permission to access the requested resource. Do not rely on obscurity of IDs for access control.",
                cwe_id: "CWE-639",
              })
            );
            return;
          } else if (altResp.status === 200 && altBody.length > 50) {
            // Accessible with different ID but can't confirm different data
            reportedEndpoints.add(endpoint.basePath);
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "IDOR",
                title: `Suspected IDOR: ${endpoint.basePath}/{id} accessible with arbitrary IDs`,
                description: `The API endpoint ${endpoint.basePath}/{id} returns data for ID ${altId} when the original reference was to ID ${endpoint.originalId}. While the response structure differs, the endpoint does not appear to restrict access based on authentication context.`,
                evidence: `Both ${endpoint.fullPath} and ${altPath} returned HTTP 200.`,
                remediation:
                  "Implement authorization checks to ensure users can only access their own resources. Use the authenticated user's session to scope data access.",
                cwe_id: "CWE-639",
              })
            );
            return;
          }
        }
      } catch {
        // Skip
      }
    });
  }

  // Test IDOR on parameter-based endpoints
  for (const endpoint of endpointsWithIds) {
    if (!endpoint.basePath.startsWith("param:")) continue;

    const paramName = endpoint.basePath.replace("param:", "");
    const alternateIds = getAlternateIds(endpoint.originalId, endpoint.idType);
    if (alternateIds.length === 0) continue;

    tasks.push(async () => {
      const reportKey = `param:${paramName}`;
      if (reportedEndpoints.has(reportKey)) return;

      try {
        // Find the URL that contains this parameter
        const targetUrl = discoveredUrls.find((u) => u.includes(`${paramName}=${endpoint.originalId}`));
        if (!targetUrl) return;

        const parsed = new URL(targetUrl);
        const origResp = await safeFetch(targetUrl);
        const origBody = await origResp.text();

        if (origResp.status !== 200) return;

        for (const altId of alternateIds) {
          if (reportedEndpoints.has(reportKey)) return;

          const altUrl = new URL(targetUrl);
          altUrl.searchParams.set(paramName, altId);
          const altResp = await safeFetch(altUrl.href);
          const altBody = await altResp.text();

          if (
            altResp.status === 200 &&
            altBody !== origBody &&
            altBody.length > 50
          ) {
            reportedEndpoints.add(reportKey);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "IDOR",
                title: `IDOR via parameter "${paramName}" - different data for different IDs`,
                description: `The parameter "${paramName}" at ${parsed.pathname} allows accessing different resources by changing the ID value. Original ID ${endpoint.originalId} and alternate ID ${altId} returned different content, suggesting missing authorization checks.`,
                evidence: `Original (${paramName}=${endpoint.originalId}): ${origBody.length} bytes. Alternate (${paramName}=${altId}): ${altBody.length} bytes. Responses differ.`,
                remediation:
                  "Implement server-side authorization checks for every resource access. Verify the requesting user has permission to access the specified resource ID.",
                cwe_id: "CWE-639",
              })
            );
            return;
          }
        }
      } catch {
        // Skip
      }
    });
  }

  // Check for mass data exposure (listing endpoints)
  for (const listPath of MASS_DATA_PATHS) {
    tasks.push(async () => {
      try {
        const listUrl = `${origin}${listPath}`;
        const resp = await safeFetch(listUrl);
        const body = await resp.text();

        if (resp.status === 200 && isJsonObject(body)) {
          const parsed = JSON.parse(body);
          const isArray = Array.isArray(parsed);
          const hasData = isArray
            ? parsed.length > 1
            : parsed.data && Array.isArray(parsed.data) && parsed.data.length > 1;

          if (hasData) {
            const count = isArray ? parsed.length : parsed.data.length;
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "IDOR",
                title: `Mass data exposure: ${listPath} returns list of ${count}+ records`,
                description: `The API endpoint ${listPath} at ${url} returns a list of all records (${count}+ items) without apparent authentication or authorization restrictions. This allows any user to enumerate and access all data.`,
                evidence: `GET ${listUrl} returned HTTP 200 with ${count} records in JSON response.`,
                remediation:
                  "Require authentication for list endpoints. Scope results to the authenticated user's data. Implement pagination with authorization. Never expose bulk data without access controls.",
                cwe_id: "CWE-862",
              })
            );
          }
        }
      } catch {
        // Skip
      }
    });
  }

  await runWithConcurrency(tasks, 5);
  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

const COMMON_API_PATHS = [
  "/api",
  "/api/v1",
  "/api/v2",
  "/api/v3",
  "/graphql",
  "/api/health",
  "/api/status",
  "/api/users",
  "/api/admin",
  "/api/config",
  "/api/info",
  "/api/docs",
  "/api/swagger",
  "/api/openapi",
];

const GRAPHQL_INTROSPECTION_QUERY = JSON.stringify({
  query: `{__schema{types{name}}}`,
});

export async function checkApiDiscovery(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const baseUrl = url.replace(/\/$/, "");
  const discoveredEndpoints: string[] = [];

  // 1. Parse HTML/JS for API endpoint patterns
  try {
    const resp = await safeFetch(url);
    const body = await resp.text();

    const apiPatterns = [
      /fetch\s*\(\s*["'`](\/api[^"'`]*?)["'`]/g,
      /axios\.\w+\s*\(\s*["'`](\/api[^"'`]*?)["'`]/g,
      /["'`](\/api\/[^"'`\s]+)["'`]/g,
      /["'`](\/graphql[^"'`\s]*)["'`]/g,
      /["'`](\/v[12]\/[^"'`\s]+)["'`]/g,
      /url:\s*["'`](\/api[^"'`]*?)["'`]/g,
      /href=["'](\/api[^"']*?)["']/g,
    ];

    const foundInSource = new Set<string>();
    for (const pattern of apiPatterns) {
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(body)) !== null) {
        foundInSource.add(match[1]);
      }
    }

    if (foundInSource.size > 0) {
      discoveredEndpoints.push(...foundInSource);
    }
  } catch {
    // Skip
  }

  // 2. Probe common API paths
  const pathChecks = COMMON_API_PATHS.map(async (path) => {
    try {
      const resp = await safeFetch(`${baseUrl}${path}`, { redirect: "manual" });
      if (resp.status >= 200 && resp.status < 400) {
        const ct = resp.headers.get("content-type") || "";
        if (ct.includes("json") || ct.includes("xml") || resp.status === 200) {
          discoveredEndpoints.push(path);
        }
      }
    } catch {
      // Skip
    }
  });

  // 3. Check GraphQL introspection
  const graphqlCheck = async () => {
    const graphqlPaths = ["/graphql", "/api/graphql", "/graphiql", "/v1/graphql"];
    for (const gqlPath of graphqlPaths) {
      try {
        const resp = await safeFetch(`${baseUrl}${gqlPath}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: GRAPHQL_INTROSPECTION_QUERY,
        });

        if (resp.status === 200) {
          const body = await resp.text();
          if (body.includes("__schema") || body.includes("types")) {
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "API Security",
                title: `GraphQL introspection enabled at ${gqlPath}`,
                description:
                  "GraphQL introspection is enabled, allowing anyone to discover the entire API schema including all types, queries, mutations, and fields. This exposes the full attack surface.",
                evidence: `POST ${gqlPath} with introspection query returned schema data. Response preview: ${body.substring(0, 200)}`,
                remediation:
                  "Disable GraphQL introspection in production. In most frameworks, this is a configuration flag (e.g., introspection: false in Apollo Server).",
                cwe_id: "CWE-200",
              })
            );
            break;
          }
        }
      } catch {
        // Skip
      }
    }
  };

  await Promise.allSettled([...pathChecks, graphqlCheck()]);

  // Report discovered endpoints
  const uniqueEndpoints = [...new Set(discoveredEndpoints)];
  if (uniqueEndpoints.length > 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "API Discovery",
        title: `${uniqueEndpoints.length} API endpoint(s) discovered`,
        description:
          "The following API endpoints were discovered through HTML/JS source analysis and path probing. Review each for proper authentication and authorization.",
        evidence: uniqueEndpoints.sort().join("\n"),
        remediation:
          "Ensure all discovered API endpoints require appropriate authentication and authorization. Remove any unused endpoints.",
        cwe_id: "CWE-200",
      })
    );
  }

  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

const GRAPHQL_PATHS = [
  "/graphql",
  "/graphiql",
  "/api/graphql",
  "/graphql/v1",
  "/query",
  "/gql",
];

const PLAYGROUND_PATHS = [
  "/graphiql",
  "/playground",
  "/altair",
  "/graphql-playground",
  "/graphql-explorer",
];

const INTROSPECTION_QUERY = JSON.stringify({
  query: "{__schema{types{name,fields{name,type{name}}}}}",
});

const DEPTH_QUERY = JSON.stringify({
  query:
    "{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename ...on Query{__typename}}}}}}}}}}}",
});

const BATCH_QUERY = JSON.stringify([
  { query: "{__typename}" },
  { query: "{__typename}" },
]);

function buildAliasQuery(count: number): string {
  const aliases = Array.from(
    { length: count },
    (_, i) => `a${i + 1}:__typename`
  ).join(" ");
  return JSON.stringify({ query: `{${aliases}}` });
}

const FIELD_SUGGESTION_QUERY = JSON.stringify({
  query: "{__invalidFieldNameForTest123}",
});

async function isGraphqlEndpoint(
  baseUrl: string,
  path: string
): Promise<{ url: string; active: boolean }> {
  const endpoint = new URL(path, baseUrl).href;
  try {
    const resp = await safeFetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ query: "{__typename}" }),
    });

    if (resp.status === 405) {
      // Try GET
      const getResp = await safeFetch(
        `${endpoint}?query=${encodeURIComponent("{__typename}")}`,
        { headers: { Accept: "application/json" } }
      );
      const getBody = await getResp.text();
      if (getBody.includes("__typename") || getBody.includes('"data"')) {
        return { url: endpoint, active: true };
      }
      return { url: endpoint, active: false };
    }

    const body = await resp.text();
    if (body.includes("__typename") || body.includes('"data"') || body.includes('"errors"')) {
      return { url: endpoint, active: true };
    }
    return { url: endpoint, active: false };
  } catch {
    return { url: endpoint, active: false };
  }
}

async function sendGraphql(
  endpoint: string,
  body: string
): Promise<{ status: number; body: string; json: any } | null> {
  try {
    const resp = await safeFetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body,
    });
    const text = await resp.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      // Not JSON
    }
    return { status: resp.status, body: text, json };
  } catch {
    return null;
  }
}

export async function checkGraphqlSecurity(
  url: string
): Promise<Finding[]> {
  const findings: Finding[] = [];

  // 1. Discover active GraphQL endpoints
  const discoveryTasks = GRAPHQL_PATHS.map(
    (path) => () => isGraphqlEndpoint(url, path)
  );
  const discoveryResults = await runWithConcurrency(discoveryTasks, 5);

  const activeEndpoints: string[] = [];
  for (const result of discoveryResults) {
    if (result.status === "fulfilled" && result.value.active) {
      activeEndpoints.push(result.value.url);
    }
  }

  if (activeEndpoints.length === 0) return findings;

  // 2. Run security checks on each active endpoint
  const checkTasks = activeEndpoints.map((endpoint) => async () => {
    // -- Introspection check --
    const introResult = await sendGraphql(endpoint, INTROSPECTION_QUERY);
    let introspectionEnabled = false;
    if (introResult?.json?.data?.__schema) {
      introspectionEnabled = true;
      const types = introResult.json.data.__schema.types || [];
      const typeNames = types
        .filter((t: any) => !t.name.startsWith("__"))
        .map((t: any) => t.name)
        .slice(0, 10);

      // Check for mutations
      const hasMutations = types.some(
        (t: any) => t.name === "Mutation" && t.fields && t.fields.length > 0
      );

      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "GraphQL Security",
          title: `GraphQL introspection enabled at ${endpoint}`,
          description: `The GraphQL endpoint at ${endpoint} allows introspection queries, exposing the entire API schema including types, fields, and relationships. This reveals the full attack surface to potential attackers.${hasMutations ? " The schema includes mutations (state-changing operations)." : ""}`,
          evidence: `POST ${endpoint} with introspection query returned schema with ${types.length} types. Sample types: ${typeNames.join(", ")}.`,
          remediation:
            "Disable introspection in production. In Apollo Server, set introspection: false. In GraphQL Yoga, use the useDisableIntrospection plugin. Allow introspection only in development environments.",
          cwe_id: "CWE-200",
        })
      );

      if (hasMutations) {
        const mutationType = types.find((t: any) => t.name === "Mutation");
        const mutationNames = (mutationType?.fields || [])
          .map((f: any) => f.name)
          .slice(0, 10);
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "GraphQL Security",
            title: `GraphQL mutations exposed at ${endpoint}`,
            description: `The GraphQL schema exposes mutations (state-changing operations). These should be properly authenticated and authorized.`,
            evidence: `Mutations found: ${mutationNames.join(", ")}${mutationNames.length >= 10 ? " (and more)" : ""}.`,
            remediation:
              "Ensure all mutations require proper authentication and authorization. Implement field-level authorization checks.",
            cwe_id: "CWE-200",
          })
        );
      }
    }

    // -- Field suggestion check --
    const suggestionResult = await sendGraphql(endpoint, FIELD_SUGGESTION_QUERY);
    if (suggestionResult?.json?.errors) {
      const errorMsg = JSON.stringify(suggestionResult.json.errors);
      if (
        errorMsg.includes("Did you mean") ||
        errorMsg.includes("suggestion") ||
        errorMsg.includes("did you mean")
      ) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "GraphQL Security",
            title: `GraphQL field suggestions enabled at ${endpoint}`,
            description: `The GraphQL endpoint returns field suggestions in error messages when an invalid field is queried. Even without introspection, an attacker can enumerate the schema by sending invalid queries and collecting suggestions.`,
            evidence: `POST ${endpoint} with invalid field "__invalidFieldNameForTest123" returned suggestions: ${errorMsg.slice(0, 200)}.`,
            remediation:
              "Disable field suggestions in production. In GraphQL.js, use the validationRules option to customize error messages. Strip suggestion text from error responses.",
            cwe_id: "CWE-200",
          })
        );
      }
    }

    // -- Query depth check --
    const depthResult = await sendGraphql(endpoint, DEPTH_QUERY);
    if (depthResult && depthResult.status === 200 && depthResult.json?.data) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "GraphQL Security",
          title: `No query depth limiting at ${endpoint}`,
          description: `The GraphQL endpoint does not enforce query depth limits. A deeply nested query (10+ levels) was accepted and processed. An attacker could craft extremely deep queries to cause Denial of Service.`,
          evidence: `POST ${endpoint} with a 10-level deep query returned HTTP ${depthResult.status} with data.`,
          remediation:
            "Implement query depth limiting. Use graphql-depth-limit or equivalent. Set maximum depth to a reasonable value (e.g., 7-10 levels). Also consider query complexity analysis.",
          cwe_id: "CWE-200",
        })
      );
    }

    // -- Batching check --
    const batchResult = await sendGraphql(endpoint, BATCH_QUERY);
    if (batchResult?.json && Array.isArray(batchResult.json)) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "GraphQL Security",
          title: `GraphQL query batching enabled at ${endpoint}`,
          description: `The GraphQL endpoint accepts batched queries (multiple operations in a single HTTP request). While useful for performance, batching can be abused to bypass rate limiting or execute brute-force attacks within a single request.`,
          evidence: `POST ${endpoint} with array of 2 queries returned an array response.`,
          remediation:
            "Limit the number of operations allowed per batch request. Implement per-operation rate limiting rather than per-request rate limiting. Consider disabling batching if not needed.",
          cwe_id: "CWE-200",
        })
      );
    }

    // -- Alias abuse check --
    const aliasBody = buildAliasQuery(100);
    const aliasResult = await sendGraphql(endpoint, aliasBody);
    if (aliasResult && aliasResult.status === 200 && aliasResult.json?.data) {
      const aliasCount = Object.keys(aliasResult.json.data).length;
      if (aliasCount >= 50) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "GraphQL Security",
            title: `No alias limiting at ${endpoint}`,
            description: `The GraphQL endpoint allows queries with many aliases (${aliasCount} aliases processed). An attacker could use aliases to multiply the cost of a query, bypassing rate limiting or causing resource exhaustion.`,
            evidence: `POST ${endpoint} with 100 aliases returned ${aliasCount} results without rate limiting or errors.`,
            remediation:
              "Implement alias limiting or query cost analysis. Limit the number of aliases per query. Use persisted queries to restrict allowed operations.",
            cwe_id: "CWE-200",
          })
        );
      }
    }

    // -- Debug mode check --
    const debugResult = await sendGraphql(
      endpoint,
      JSON.stringify({ query: "{__typename}" })
    );
    if (debugResult?.json?.extensions) {
      const extensions = debugResult.json.extensions;
      const hasDebugInfo =
        extensions.tracing ||
        extensions.debug ||
        extensions.exception ||
        extensions.stacktrace ||
        extensions.cost;

      if (hasDebugInfo) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "GraphQL Security",
            title: `GraphQL debug/tracing information exposed at ${endpoint}`,
            description: `The GraphQL endpoint returns debug or tracing information in the "extensions" field of responses. This can reveal internal server details, performance characteristics, and implementation specifics.`,
            evidence: `POST ${endpoint} response includes extensions with: ${Object.keys(extensions).join(", ")}.`,
            remediation:
              "Disable debug mode, tracing, and detailed error reporting in production. Remove the Apollo tracing plugin or equivalent in production builds.",
            cwe_id: "CWE-200",
          })
        );
      }
    }
  });

  await runWithConcurrency(checkTasks, 3);

  // 3. Check for GraphQL playground/explorer UIs
  const playgroundTasks = PLAYGROUND_PATHS.map((path) => async () => {
    try {
      const playgroundUrl = new URL(path, url).href;
      const resp = await safeFetch(playgroundUrl, {
        headers: { Accept: "text/html" },
      });
      if (resp.status === 200) {
        const body = await resp.text();
        if (
          body.includes("graphql-playground") ||
          body.includes("GraphiQL") ||
          body.includes("graphiql") ||
          body.includes("altair") ||
          body.includes("GraphQL Playground") ||
          body.includes("graphql-explorer")
        ) {
          findings.push(
            makeFinding({
              severity: "INFO",
              category: "GraphQL Security",
              title: `GraphQL IDE/playground accessible at ${playgroundUrl}`,
              description: `A GraphQL development IDE (playground/explorer) is publicly accessible at ${playgroundUrl}. This provides an interactive interface for exploring and querying the GraphQL API, making it easier for attackers to discover and test the API.`,
              evidence: `GET ${playgroundUrl} returned a GraphQL IDE interface.`,
              remediation:
                "Disable GraphQL playground/explorer in production. Restrict access to development environments only, or require authentication.",
              cwe_id: "CWE-200",
            })
          );
        }
      }
    } catch {
      // Skip
    }
  });

  await runWithConcurrency(playgroundTasks, 5);

  return findings;
}

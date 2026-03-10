import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

const METHODS_TO_TEST = ["OPTIONS", "PUT", "DELETE", "PATCH", "TRACE"] as const;

export async function checkMethods(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const allowedMethods: string[] = [];

  const checks = METHODS_TO_TEST.map(async (method) => {
    try {
      const resp = await safeFetch(url, { method, redirect: "manual" });

      // TRACE is a special case - XST vulnerability
      if (method === "TRACE" && resp.status === 200) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "HTTP Methods",
            title: "TRACE method enabled (Cross-Site Tracing risk)",
            description:
              "The TRACE HTTP method is enabled on the server. This can be exploited in Cross-Site Tracing (XST) attacks to steal credentials from httponly cookies.",
            evidence: `TRACE ${url} returned HTTP ${resp.status}`,
            remediation:
              "Disable the TRACE method on the web server. For Apache: TraceEnable Off. For Nginx, TRACE is disabled by default.",
            cwe_id: "CWE-693",
          })
        );
        return;
      }

      // OPTIONS reveals allowed methods
      if (method === "OPTIONS" && resp.status < 400) {
        const allow = resp.headers.get("allow") || resp.headers.get("access-control-allow-methods");
        if (allow) {
          allowedMethods.push(...allow.split(",").map((m) => m.trim()));
        }
        return;
      }

      // Other dangerous methods
      if (
        (method === "PUT" || method === "DELETE") &&
        resp.status >= 200 &&
        resp.status < 400 &&
        resp.status !== 301 &&
        resp.status !== 302
      ) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "HTTP Methods",
            title: `${method} method may be allowed`,
            description: `The server responded with HTTP ${resp.status} to a ${method} request. If this method is unintentionally enabled, it may allow unauthorized modification or deletion of resources.`,
            evidence: `${method} ${url} returned HTTP ${resp.status}`,
            remediation: `Disable the ${method} method if it is not required. Ensure proper authentication and authorization for any allowed write methods.`,
            cwe_id: "CWE-749",
          })
        );
      }
    } catch {
      // Skip on error
    }
  });

  await Promise.allSettled(checks);

  // Report allowed methods from OPTIONS
  if (allowedMethods.length > 0) {
    const dangerous = allowedMethods.filter((m) =>
      ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m.toUpperCase())
    );

    if (dangerous.length > 0) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "HTTP Methods",
          title: `Potentially dangerous methods listed: ${dangerous.join(", ")}`,
          description: `The OPTIONS response advertises the following potentially dangerous methods: ${dangerous.join(", ")}. Verify these are intentionally enabled.`,
          evidence: `OPTIONS response Allow/ACAM: ${allowedMethods.join(", ")}`,
          remediation:
            "Restrict HTTP methods to only those needed (typically GET, POST, HEAD). Disable TRACE, PUT, DELETE unless explicitly required.",
          cwe_id: "CWE-749",
        })
      );
    }
  }

  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkRequestSmuggling(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Baseline request
  let baseResp: Response;
  try {
    baseResp = await safeFetch(url);
  } catch {
    return findings;
  }

  const server = baseResp.headers.get("server") ?? "";
  const via = baseResp.headers.get("via") ?? "";
  const connection = baseResp.headers.get("connection") ?? "";

  // Check for proxy/CDN indicators (desync risk is higher with proxies)
  const hasProxy = !!(via || baseResp.headers.get("x-cache") || baseResp.headers.get("x-served-by"));

  if (hasProxy) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Request Smuggling",
        title: "Reverse proxy or CDN detected",
        description:
          "The application appears to be behind a reverse proxy or CDN. Request smuggling attacks exploit differences in how the frontend proxy and backend server parse HTTP requests.",
        evidence: `Via: ${via || "N/A"}, X-Cache: ${baseResp.headers.get("x-cache") ?? "N/A"}, X-Served-By: ${baseResp.headers.get("x-served-by") ?? "N/A"}`,
        remediation:
          "Ensure frontend and backend servers use the same HTTP parsing rules. Prefer HTTP/2 end-to-end.",
        cwe_id: "CWE-444",
      })
    );
  }

  // Test Transfer-Encoding handling
  const teResults = await Promise.allSettled([
    // CL-TE indicator: send both Content-Length and Transfer-Encoding
    (async () => {
      try {
        const resp = await safeFetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "4",
            "Transfer-Encoding": "chunked",
          },
          body: "0\r\n\r\n",
        });
        return { status: resp.status, headers: Object.fromEntries(resp.headers.entries()) };
      } catch (err: any) {
        return { error: err?.message ?? String(err) };
      }
    })(),

    // Obfuscated Transfer-Encoding
    (async () => {
      try {
        const resp = await safeFetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Transfer-Encoding": "chunked",
            "Transfer-encoding": "x",
          },
          body: "0\r\n\r\n",
        });
        return { status: resp.status };
      } catch (err: any) {
        return { error: err?.message ?? String(err) };
      }
    })(),
  ]);

  // Analyze TE test results
  for (const result of teResults) {
    if (result.status === "fulfilled") {
      const val = result.value;
      if ("error" in val && val.error) {
        // Connection errors could indicate parsing issues
        if (/timeout|abort|reset|refused/i.test(val.error)) {
          findings.push(
            makeFinding({
              severity: "INFO",
              category: "Request Smuggling",
              title: "Unusual behavior with Transfer-Encoding header",
              description:
                "Sending requests with Transfer-Encoding: chunked caused connection issues, which could indicate inconsistent HTTP parsing between the proxy and backend.",
              evidence: `Error: ${val.error}`,
              remediation:
                "Review how your proxy and backend handle Transfer-Encoding headers. Consider disabling chunked encoding at the proxy level if not needed.",
              cwe_id: "CWE-444",
            })
          );
          break;
        }
      }
    }
  }

  // Check for Connection: keep-alive support (prerequisite for smuggling)
  if (connection.toLowerCase().includes("keep-alive") || !connection) {
    // keep-alive is default in HTTP/1.1
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Request Smuggling",
        title: "HTTP keep-alive connections supported",
        description:
          "The server supports persistent (keep-alive) connections, which is a prerequisite for HTTP request smuggling attacks. This is standard behavior and not a vulnerability on its own.",
        evidence: `Connection: ${connection || "default (keep-alive for HTTP/1.1)"}`,
        remediation:
          "Ensure consistent HTTP parsing between all layers. Consider using HTTP/2 end-to-end to mitigate HTTP/1.1 smuggling attacks.",
        cwe_id: "CWE-444",
      })
    );
  }

  // Check for HTTP/2 support indicator
  const altSvc = baseResp.headers.get("alt-svc") ?? "";
  if (altSvc.includes("h2") || altSvc.includes("h3")) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Request Smuggling",
        title: "HTTP/2 or HTTP/3 support detected",
        description:
          "The server advertises HTTP/2 or HTTP/3 support. While HTTP/2 mitigates traditional smuggling, H2-to-H1 downgrade scenarios at reverse proxies can introduce new smuggling variants (H2.CL, H2.TE).",
        evidence: `Alt-Svc: ${altSvc}`,
        remediation:
          "Use HTTP/2 end-to-end (both at the proxy and backend) to eliminate downgrade-based smuggling. Monitor for H2-specific smuggling variants.",
        cwe_id: "CWE-444",
      })
    );
  }

  // Summary assessment
  if (hasProxy) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Request Smuggling",
        title: "Request smuggling risk: proxy architecture detected",
        description:
          "The multi-layer architecture (proxy/CDN + backend) creates potential for HTTP request smuggling if the layers parse requests differently. This is especially relevant for CL-TE and TE-CL desync attacks.",
        evidence: `Server: ${server || "N/A"}, Via: ${via || "N/A"}, Proxy detected: Yes`,
        remediation:
          "1. Normalize HTTP requests at the edge proxy. 2. Reject ambiguous requests (both CL and TE). 3. Use HTTP/2 end-to-end. 4. Test with tools like smuggler.py or HTTP Request Smuggler Burp extension.",
        cwe_id: "CWE-444",
      })
    );
  }

  return findings;
}

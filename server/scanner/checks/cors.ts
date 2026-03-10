import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkCors(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Test 1: Reflect arbitrary origin
  try {
    const resp = await safeFetch(url, {
      headers: { Origin: "https://evil.com" } as Record<string, string>,
    });
    const acao = resp.headers.get("access-control-allow-origin");
    const acac = resp.headers.get("access-control-allow-credentials");

    if (acao === "https://evil.com") {
      findings.push(
        makeFinding({
          severity: acac === "true" ? "CRITICAL" : "HIGH",
          category: "CORS",
          title: "CORS reflects arbitrary Origin header",
          description:
            acac === "true"
              ? "The server reflects any Origin with Allow-Credentials: true. This allows any website to make authenticated requests and read responses, leading to full account takeover."
              : "The server reflects any Origin header in Access-Control-Allow-Origin, potentially allowing cross-origin data theft.",
          evidence: `Request Origin: https://evil.com -> ACAO: ${acao}${acac ? `, ACAC: ${acac}` : ""}`,
          remediation:
            "Validate the Origin header against a whitelist of trusted domains. Never reflect arbitrary origins.",
          cwe_id: "CWE-942",
        })
      );
    }
  } catch {
    // Request failed, skip
  }

  // Test 2: Null origin
  try {
    const resp = await safeFetch(url, {
      headers: { Origin: "null" } as Record<string, string>,
    });
    const acao = resp.headers.get("access-control-allow-origin");

    if (acao === "null") {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "CORS",
          title: "CORS allows null Origin",
          description:
            "The server accepts Origin: null, which can be triggered from sandboxed iframes and local files, enabling cross-origin attacks.",
          evidence: `Request Origin: null -> ACAO: ${acao}`,
          remediation:
            "Do not allow 'null' as a valid origin in CORS responses.",
          cwe_id: "CWE-942",
        })
      );
    }
  } catch {
    // Request failed, skip
  }

  // Test 3: Wildcard with credentials
  try {
    const resp = await safeFetch(url);
    const acao = resp.headers.get("access-control-allow-origin");
    const acac = resp.headers.get("access-control-allow-credentials");

    if (acao === "*" && acac === "true") {
      findings.push(
        makeFinding({
          severity: "CRITICAL",
          category: "CORS",
          title: "CORS wildcard origin with credentials",
          description:
            "The server returns Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true. Although browsers block this combination, misconfigured proxies may not, and it indicates a fundamental CORS misunderstanding.",
          evidence: `ACAO: *, ACAC: true`,
          remediation:
            "Never combine wildcard origin with credentials. Use an explicit origin whitelist.",
          cwe_id: "CWE-942",
        })
      );
    }
  } catch {
    // Request failed, skip
  }

  // Test 4: Subdomain trust
  try {
    const domain = new URL(url).hostname;
    const testOrigin = `https://evil.${domain}`;
    const resp = await safeFetch(url, {
      headers: { Origin: testOrigin } as Record<string, string>,
    });
    const acao = resp.headers.get("access-control-allow-origin");

    if (acao === testOrigin) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "CORS",
          title: "CORS trusts subdomains blindly",
          description:
            "The server appears to trust any subdomain as a valid origin. If any subdomain is compromised (e.g., via subdomain takeover), an attacker can perform cross-origin requests.",
          evidence: `Request Origin: ${testOrigin} -> ACAO: ${acao}`,
          remediation:
            "Restrict CORS to explicitly trusted origins rather than using regex or suffix matching on domains.",
          cwe_id: "CWE-942",
        })
      );
    }
  } catch {
    // Request failed, skip
  }

  return findings;
}

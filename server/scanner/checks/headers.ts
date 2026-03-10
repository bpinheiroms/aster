import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkHeaders(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  const resp = await safeFetch(url);
  const headers = resp.headers;

  // Strict-Transport-Security
  const hsts = headers.get("strict-transport-security");
  if (!hsts) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing Strict-Transport-Security header",
        description:
          "The server does not send the HSTS header, which allows downgrade attacks and cookie hijacking.",
        evidence: "Header Strict-Transport-Security is absent from the response.",
        remediation:
          "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        cwe_id: "CWE-319",
      })
    );
  }

  // Content-Security-Policy
  const csp = headers.get("content-security-policy");
  if (!csp) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing Content-Security-Policy header",
        description:
          "No CSP header is set, increasing risk of XSS and data injection attacks.",
        evidence: "Header Content-Security-Policy is absent from the response.",
        remediation:
          "Implement a Content-Security-Policy header with a strict policy. Start with: default-src 'self'",
        cwe_id: "CWE-693",
      })
    );
  }

  // X-Content-Type-Options
  const xcto = headers.get("x-content-type-options");
  if (!xcto) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Security Headers",
        title: "Missing X-Content-Type-Options header",
        description:
          "Without this header, browsers may MIME-sniff the response, potentially executing malicious content.",
        evidence: "Header X-Content-Type-Options is absent from the response.",
        remediation: "Add the header: X-Content-Type-Options: nosniff",
        cwe_id: "CWE-693",
      })
    );
  }

  // X-Frame-Options
  const xfo = headers.get("x-frame-options");
  if (!xfo) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing X-Frame-Options header",
        description:
          "The page can be embedded in an iframe by any site, enabling clickjacking attacks.",
        evidence: "Header X-Frame-Options is absent from the response.",
        remediation: "Add the header: X-Frame-Options: DENY or SAMEORIGIN",
        cwe_id: "CWE-1021",
      })
    );
  }

  // X-XSS-Protection (deprecated)
  const xxss = headers.get("x-xss-protection");
  if (xxss) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Security Headers",
        title: "Deprecated X-XSS-Protection header present",
        description:
          "The X-XSS-Protection header is deprecated and can introduce additional vulnerabilities in some browsers. CSP is the modern replacement.",
        evidence: `X-XSS-Protection: ${xxss}`,
        remediation:
          "Remove X-XSS-Protection and rely on Content-Security-Policy instead.",
        cwe_id: "CWE-693",
      })
    );
  }

  // Referrer-Policy
  const rp = headers.get("referrer-policy");
  if (!rp) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Security Headers",
        title: "Missing Referrer-Policy header",
        description:
          "Without a Referrer-Policy, the browser may send the full URL in the Referer header to other sites, potentially leaking sensitive data.",
        evidence: "Header Referrer-Policy is absent from the response.",
        remediation:
          "Add the header: Referrer-Policy: strict-origin-when-cross-origin",
        cwe_id: "CWE-200",
      })
    );
  }

  // Permissions-Policy
  const pp = headers.get("permissions-policy");
  if (!pp) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Security Headers",
        title: "Missing Permissions-Policy header",
        description:
          "Without Permissions-Policy, the page may be able to use sensitive browser features (camera, mic, geolocation) without explicit control.",
        evidence: "Header Permissions-Policy is absent from the response.",
        remediation:
          "Add a Permissions-Policy header restricting unused features, e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        cwe_id: "CWE-693",
      })
    );
  }

  // Cache-Control
  const cc = headers.get("cache-control");
  if (!cc || (!cc.includes("no-store") && !cc.includes("no-cache"))) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Security Headers",
        title: "Missing or weak Cache-Control header",
        description:
          "Sensitive pages may be cached by browsers or proxies, potentially exposing data to unauthorized users.",
        evidence: cc
          ? `Cache-Control: ${cc}`
          : "Header Cache-Control is absent from the response.",
        remediation:
          "For sensitive pages, set: Cache-Control: no-store, no-cache, must-revalidate",
        cwe_id: "CWE-525",
      })
    );
  }

  // Server header information leak
  const server = headers.get("server");
  if (server) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Security Headers",
        title: "Server header exposes technology information",
        description:
          "The Server header reveals information about the web server software, which can help attackers identify known vulnerabilities.",
        evidence: `Server: ${server}`,
        remediation:
          "Remove or obfuscate the Server header to prevent technology fingerprinting.",
        cwe_id: "CWE-200",
      })
    );
  }

  // X-Powered-By information leak
  const xpb = headers.get("x-powered-by");
  if (xpb) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Security Headers",
        title: "X-Powered-By header exposes technology stack",
        description:
          "The X-Powered-By header discloses the application framework, aiding attackers in targeting known vulnerabilities.",
        evidence: `X-Powered-By: ${xpb}`,
        remediation:
          "Remove the X-Powered-By header from server responses.",
        cwe_id: "CWE-200",
      })
    );
  }

  return findings;
}

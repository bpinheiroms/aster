import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkTls(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const parsed = new URL(url);

  // Check HTTP -> HTTPS redirect
  if (parsed.protocol === "https:") {
    try {
      const httpUrl = url.replace("https://", "http://");
      const resp = await safeFetch(httpUrl, { redirect: "manual" });
      const location = resp.headers.get("location");

      if (resp.status >= 300 && resp.status < 400 && location) {
        if (!location.startsWith("https://")) {
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "TLS/SSL",
              title: "HTTP does not redirect to HTTPS",
              description:
                "The HTTP version of the site redirects but not to an HTTPS URL, leaving users vulnerable to man-in-the-middle attacks.",
              evidence: `HTTP ${resp.status} redirect to: ${location}`,
              remediation:
                "Configure the server to redirect all HTTP requests to HTTPS (301 redirect).",
              cwe_id: "CWE-319",
            })
          );
        }
      } else if (resp.status < 300 || resp.status >= 400) {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "TLS/SSL",
            title: "HTTP does not redirect to HTTPS",
            description:
              "The HTTP version of the site does not redirect to HTTPS. Users accessing the site via HTTP are not protected by encryption.",
            evidence: `HTTP request returned status ${resp.status} instead of a redirect to HTTPS.`,
            remediation:
              "Configure the server to redirect all HTTP requests to HTTPS with a 301 redirect.",
            cwe_id: "CWE-319",
          })
        );
      }
    } catch {
      // HTTP port may be closed, which is acceptable
    }
  } else {
    findings.push(
      makeFinding({
        severity: "HIGH",
        category: "TLS/SSL",
        title: "Site accessed over HTTP (no HTTPS)",
        description:
          "The target URL uses HTTP instead of HTTPS. All traffic is transmitted in plaintext.",
        evidence: `URL scheme is http://`,
        remediation:
          "Enable TLS/SSL and serve the site exclusively over HTTPS.",
        cwe_id: "CWE-319",
      })
    );
  }

  // Check HSTS header details
  try {
    const resp = await safeFetch(url);
    const hsts = resp.headers.get("strict-transport-security");

    if (hsts) {
      // Check max-age
      const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
      if (maxAgeMatch) {
        const maxAge = parseInt(maxAgeMatch[1], 10);
        if (maxAge < 31536000) {
          findings.push(
            makeFinding({
              severity: "LOW",
              category: "TLS/SSL",
              title: "HSTS max-age is too short",
              description: `The HSTS max-age is ${maxAge} seconds (${Math.round(maxAge / 86400)} days). It should be at least 1 year (31536000 seconds).`,
              evidence: `Strict-Transport-Security: ${hsts}`,
              remediation:
                "Set max-age to at least 31536000 (1 year): Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
              cwe_id: "CWE-319",
            })
          );
        }
      }

      // Check includeSubDomains
      if (!/includeSubDomains/i.test(hsts)) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "TLS/SSL",
            title: "HSTS missing includeSubDomains directive",
            description:
              "The HSTS header does not include the includeSubDomains directive, leaving subdomains vulnerable to downgrade attacks.",
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation:
              "Add includeSubDomains to the HSTS header.",
            cwe_id: "CWE-319",
          })
        );
      }

      // Check preload
      if (!/preload/i.test(hsts)) {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "TLS/SSL",
            title: "HSTS preload directive not set",
            description:
              "The HSTS header does not include the preload directive. Adding it and submitting to hstspreload.org provides protection even on first visit.",
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation:
              "Add the preload directive and submit the domain to hstspreload.org.",
            cwe_id: "CWE-319",
          })
        );
      }
    }
  } catch {
    // Already checked in headers module
  }

  return findings;
}

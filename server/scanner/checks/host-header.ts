import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

const EVIL_HOST = "evil.com";

// Check if the evil host appears in a meaningful context (href, action, src, or similar attributes)
// rather than just being reflected in error messages
function isReflectedMeaningfully(body: string, host: string): boolean {
  const meaningfulPatterns = [
    new RegExp(`href\\s*=\\s*["'][^"']*${host.replace(/\./g, "\\.")}[^"']*["']`, "i"),
    new RegExp(`action\\s*=\\s*["'][^"']*${host.replace(/\./g, "\\.")}[^"']*["']`, "i"),
    new RegExp(`src\\s*=\\s*["'][^"']*${host.replace(/\./g, "\\.")}[^"']*["']`, "i"),
    new RegExp(`https?://${host.replace(/\./g, "\\.")}`, "i"),
  ];
  return meaningfulPatterns.some((p) => p.test(body));
}

export async function checkHostHeader(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reported = new Set<string>();

  const checks = [
    // 1. Host header injection
    async () => {
      try {
        const resp = await safeFetch(url, {
          headers: { Host: EVIL_HOST },
          redirect: "manual",
        });
        const body = await resp.text();
        const location = resp.headers.get("location") || "";

        // Skip body check entirely if response is an error page (4xx/5xx)
        // CDNs and frameworks often reflect the host in error messages
        if (
          resp.status < 400 &&
          isReflectedMeaningfully(body, EVIL_HOST) &&
          !reported.has("host-body")
        ) {
          reported.add("host-body");
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Host Header Injection",
              title: "Host header value reflected in response body",
              description:
                "The application reflects the Host header value in the response body in a meaningful context (links, forms, etc.). This can be exploited for cache poisoning, password reset poisoning, and other attacks.",
              evidence: `Sent Host: ${EVIL_HOST} - the value was found reflected in href/action/src attributes in the response body.`,
              remediation:
                "Do not trust the Host header for generating URLs. Use a server-side configured base URL. Validate the Host header against an allowlist of expected values.",
              cwe_id: "CWE-644",
            })
          );
        }

        if (location.includes(EVIL_HOST) && !reported.has("host-location")) {
          reported.add("host-location");
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Host Header Injection",
              title: "Host header value reflected in Location header",
              description:
                "The application uses the Host header value in redirect URLs. This can be exploited for phishing via password reset poisoning or open redirect attacks.",
              evidence: `Sent Host: ${EVIL_HOST} - Location header contained: ${location}`,
              remediation:
                "Never use the Host header to construct redirect URLs. Use a hardcoded or server-configured base URL.",
              cwe_id: "CWE-644",
            })
          );
        }
      } catch {
        // Skip
      }
    },

    // 2. X-Forwarded-Host injection
    async () => {
      try {
        const resp = await safeFetch(url, {
          headers: { "X-Forwarded-Host": EVIL_HOST },
          redirect: "manual",
        });
        const body = await resp.text();
        const location = resp.headers.get("location") || "";

        const bodyMatch = resp.status < 400 && isReflectedMeaningfully(body, EVIL_HOST);
        const locationMatch = location.includes(EVIL_HOST);
        if (
          (bodyMatch || locationMatch) &&
          !reported.has("xfh")
        ) {
          reported.add("xfh");
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Host Header Injection",
              title: "X-Forwarded-Host header value reflected in response",
              description:
                "The application trusts and reflects the X-Forwarded-Host header. This can be exploited for cache poisoning, password reset poisoning, and web cache deception attacks.",
              evidence: `Sent X-Forwarded-Host: ${EVIL_HOST} - the value was reflected in the response.`,
              remediation:
                "Ignore X-Forwarded-Host from untrusted sources. Only trust this header from known reverse proxies. Use a server-configured base URL.",
              cwe_id: "CWE-644",
            })
          );
        }
      } catch {
        // Skip
      }
    },

    // 3. X-Host injection
    async () => {
      try {
        const resp = await safeFetch(url, {
          headers: { "X-Host": EVIL_HOST },
          redirect: "manual",
        });
        const body = await resp.text();
        const location = resp.headers.get("location") || "";

        const xhostBodyMatch = resp.status < 400 && isReflectedMeaningfully(body, EVIL_HOST);
        const xhostLocationMatch = location.includes(EVIL_HOST);
        if (
          (xhostBodyMatch || xhostLocationMatch) &&
          !reported.has("xhost")
        ) {
          reported.add("xhost");
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Host Header Injection",
              title: "X-Host header value reflected in response",
              description:
                "The application reflects the X-Host header value. This non-standard header is sometimes used by applications and can be exploited for host header attacks.",
              evidence: `Sent X-Host: ${EVIL_HOST} - the value was reflected in the response.`,
              remediation:
                "Do not process the X-Host header. Use a server-configured base URL for generating links and redirects.",
              cwe_id: "CWE-644",
            })
          );
        }
      } catch {
        // Skip
      }
    },

    // 4. Password reset poisoning check
    async () => {
      try {
        // Look for password reset forms/links in the page
        const resp = await safeFetch(url);
        const body = await resp.text();
        const hasResetLink =
          /password.?reset|forgot.?password|reset.?password/i.test(body);
        if (hasResetLink && !reported.has("reset-hint")) {
          // Try sending a reset-like request with poisoned host
          const resetPaths = [
            "/password/reset",
            "/forgot-password",
            "/reset-password",
            "/auth/reset",
          ];
          const baseUrl = url.replace(/\/$/, "");
          for (const path of resetPaths) {
            try {
              const resetResp = await safeFetch(`${baseUrl}${path}`, {
                headers: { Host: EVIL_HOST },
                redirect: "manual",
              });
              const resetBody = await resetResp.text();
              // Skip error pages and require meaningful reflection
              if (
                resetResp.status < 400 &&
                isReflectedMeaningfully(resetBody, EVIL_HOST)
              ) {
                reported.add("reset-hint");
                findings.push(
                  makeFinding({
                    severity: "HIGH",
                    category: "Host Header Injection",
                    title:
                      "Potential password reset poisoning via Host header",
                    description:
                      "A password reset endpoint reflects the Host header value, which could allow an attacker to poison password reset links and steal tokens.",
                    evidence: `POST ${baseUrl}${path} with Host: ${EVIL_HOST} - evil host reflected in response.`,
                    remediation:
                      "Use a hardcoded base URL for password reset links. Never derive reset URLs from the Host header.",
                    cwe_id: "CWE-644",
                  })
                );
                break;
              }
            } catch {
              // Skip
            }
          }
        }
      } catch {
        // Skip
      }
    },
  ];

  await Promise.allSettled(checks.map((fn) => fn()));
  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkClickjacking(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  try {
    const resp = await safeFetch(url);
    const xfo = resp.headers.get("x-frame-options");
    const csp = resp.headers.get("content-security-policy");

    // Parse CSP for frame-ancestors
    let hasFrameAncestors = false;
    let frameAncestorsValue = "";
    if (csp) {
      const directives = csp.split(";").map((d) => d.trim().toLowerCase());
      for (const directive of directives) {
        if (directive.startsWith("frame-ancestors")) {
          hasFrameAncestors = true;
          frameAncestorsValue = directive;
          break;
        }
      }
    }

    // Check X-Frame-Options for weak values
    if (xfo) {
      const xfoUpper = xfo.toUpperCase().trim();
      if (xfoUpper === "ALLOWALL") {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "Clickjacking",
            title: "X-Frame-Options set to ALLOWALL",
            description:
              "The X-Frame-Options header is set to ALLOWALL, which explicitly allows the page to be framed by any origin. This provides no clickjacking protection.",
            evidence: `X-Frame-Options: ${xfo}`,
            remediation:
              "Set X-Frame-Options to DENY or SAMEORIGIN. Additionally, use CSP frame-ancestors directive for modern browser support.",
            cwe_id: "CWE-1021",
          })
        );
      } else if (
        xfoUpper !== "DENY" &&
        xfoUpper !== "SAMEORIGIN" &&
        !xfoUpper.startsWith("ALLOW-FROM")
      ) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Clickjacking",
            title: "X-Frame-Options has invalid value",
            description: `The X-Frame-Options header has an unrecognized value "${xfo}". Browsers may ignore it, leaving the page vulnerable to clickjacking.`,
            evidence: `X-Frame-Options: ${xfo}`,
            remediation:
              "Set X-Frame-Options to DENY or SAMEORIGIN. Use CSP frame-ancestors for more flexible control.",
            cwe_id: "CWE-1021",
          })
        );
      }
    }

    // If neither X-Frame-Options nor CSP frame-ancestors is set
    if (!xfo && !hasFrameAncestors) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Clickjacking",
          title: "No clickjacking protection detected",
          description:
            "Neither X-Frame-Options nor CSP frame-ancestors directive is set. The page can be embedded in an iframe by any website, making it vulnerable to clickjacking attacks where users are tricked into clicking hidden elements.",
          evidence:
            "X-Frame-Options header is absent. Content-Security-Policy does not contain frame-ancestors directive.",
          remediation:
            "Add both X-Frame-Options: DENY (or SAMEORIGIN) and Content-Security-Policy: frame-ancestors 'self' headers. CSP frame-ancestors supersedes X-Frame-Options in modern browsers.",
          cwe_id: "CWE-1021",
        })
      );
    } else if (xfo && !hasFrameAncestors) {
      // X-Frame-Options present but no CSP frame-ancestors
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "Clickjacking",
          title: "Missing CSP frame-ancestors directive",
          description:
            "While X-Frame-Options is set, the CSP frame-ancestors directive is not present. CSP frame-ancestors provides more flexible and standardized clickjacking protection and supersedes X-Frame-Options.",
          evidence: `X-Frame-Options: ${xfo}. CSP frame-ancestors: not set.`,
          remediation:
            "Add Content-Security-Policy: frame-ancestors 'self' (or appropriate value) in addition to X-Frame-Options for comprehensive protection.",
          cwe_id: "CWE-1021",
        })
      );
    }

    // Check if frame-ancestors is overly permissive
    if (hasFrameAncestors && frameAncestorsValue.includes("*")) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Clickjacking",
          title: "CSP frame-ancestors allows all origins",
          description:
            "The CSP frame-ancestors directive uses a wildcard (*), allowing any website to embed this page in an iframe. This provides no clickjacking protection.",
          evidence: `Content-Security-Policy: ${frameAncestorsValue}`,
          remediation:
            "Restrict frame-ancestors to specific trusted origins or use 'self' to only allow same-origin framing.",
          cwe_id: "CWE-1021",
        })
      );
    }
  } catch {
    // Skip on error
  }

  return findings;
}

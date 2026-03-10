import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

function parseCSP(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    directives.set(name, tokens.slice(1));
  }
  return directives;
}

function getEffectiveSources(directives: Map<string, string[]>, directive: string): string[] | null {
  if (directives.has(directive)) return directives.get(directive)!;
  if (directive !== "default-src" && directives.has("default-src")) return directives.get("default-src")!;
  return null;
}

const OVERLY_PERMISSIVE_DOMAINS = [
  "*.googleapis.com",
  "*.cloudflare.com",
  "*.amazonaws.com",
  "*.cloudfront.net",
  "*.azurewebsites.net",
  "*.herokuapp.com",
  "*.firebaseapp.com",
  "*.appspot.com",
];

export async function checkCspAnalysis(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let resp: Response;
  try {
    resp = await safeFetch(url);
  } catch {
    return findings;
  }

  const csp = resp.headers.get("content-security-policy");
  const cspReportOnly = resp.headers.get("content-security-policy-report-only");

  // If no CSP at all, skip (the headers check already reports missing CSP)
  if (!csp && !cspReportOnly) return findings;

  // Report-only without enforcement
  if (!csp && cspReportOnly) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "CSP Analysis",
        title: "CSP is in report-only mode with no enforcement",
        description:
          "The Content-Security-Policy-Report-Only header is set but there is no enforcing Content-Security-Policy header. This means violations are only reported, not blocked.",
        evidence: `Content-Security-Policy-Report-Only: ${cspReportOnly.substring(0, 200)}`,
        remediation:
          "After reviewing reports, promote the policy to an enforcing Content-Security-Policy header.",
        cwe_id: "CWE-693",
      })
    );
  }

  const policyStr = csp || cspReportOnly!;
  const directives = parseCSP(policyStr);

  // Check unsafe-inline in script-src
  const scriptSources = getEffectiveSources(directives, "script-src");
  if (scriptSources) {
    if (scriptSources.includes("'unsafe-inline'")) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "CSP Analysis",
          title: "CSP allows 'unsafe-inline' in script-src",
          description:
            "The CSP allows inline script execution, which largely negates XSS protection provided by CSP. Attackers can inject inline scripts to execute arbitrary code.",
          evidence: `script-src includes 'unsafe-inline': ${scriptSources.join(" ")}`,
          remediation:
            "Remove 'unsafe-inline' and use nonce-based or hash-based CSP for inline scripts.",
          cwe_id: "CWE-693",
        })
      );
    }

    if (scriptSources.includes("'unsafe-eval'")) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "CSP Analysis",
          title: "CSP allows 'unsafe-eval' in script-src",
          description:
            "The CSP allows eval() and similar functions, enabling attackers to execute dynamically constructed code if they can inject content.",
          evidence: `script-src includes 'unsafe-eval': ${scriptSources.join(" ")}`,
          remediation:
            "Remove 'unsafe-eval' and refactor code to avoid eval(), Function(), setTimeout(string), and setInterval(string).",
          cwe_id: "CWE-693",
        })
      );
    }

    if (scriptSources.includes("data:")) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "CSP Analysis",
          title: "CSP allows data: URIs in script-src",
          description:
            "The CSP allows data: URIs for scripts, enabling attackers to inject script content via data: URIs.",
          evidence: `script-src includes 'data:': ${scriptSources.join(" ")}`,
          remediation: "Remove 'data:' from script-src directive.",
          cwe_id: "CWE-693",
        })
      );
    }
  }

  // Check all directives for wildcards and http:
  for (const [directive, sources] of directives) {
    if (sources.includes("*")) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "CSP Analysis",
          title: `CSP wildcard '*' in ${directive}`,
          description: `The '${directive}' directive uses a wildcard '*', allowing content from any source. This severely weakens CSP protection.`,
          evidence: `${directive}: ${sources.join(" ")}`,
          remediation: `Replace '*' in ${directive} with specific trusted domains.`,
          cwe_id: "CWE-693",
        })
      );
    }

    for (const src of sources) {
      if (src.startsWith("http:")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "CSP Analysis",
            title: `CSP allows HTTP source in ${directive}`,
            description: `The '${directive}' directive allows loading content over unencrypted HTTP, which can be intercepted by man-in-the-middle attacks.`,
            evidence: `${directive} includes HTTP source: ${src}`,
            remediation: `Use only HTTPS sources in the ${directive} directive.`,
            cwe_id: "CWE-319",
          })
        );
        break; // Only report once per directive
      }
    }

    // Check for overly permissive cloud/CDN domains
    for (const src of sources) {
      const srcLower = src.toLowerCase();
      for (const permissive of OVERLY_PERMISSIVE_DOMAINS) {
        if (srcLower === permissive || srcLower === permissive.replace("*.", "")) {
          findings.push(
            makeFinding({
              severity: "LOW",
              category: "CSP Analysis",
              title: `CSP allows overly broad domain in ${directive}`,
              description: `The '${directive}' directive allows '${src}', which is a broad cloud/CDN wildcard. Attackers could host malicious content on the same platform to bypass CSP.`,
              evidence: `${directive}: ${sources.join(" ")}`,
              remediation: `Restrict to specific subdomains instead of ${src}.`,
              cwe_id: "CWE-693",
            })
          );
          break;
        }
      }
    }
  }

  // Missing frame-ancestors (clickjacking)
  if (!directives.has("frame-ancestors")) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "CSP Analysis",
        title: "CSP missing frame-ancestors directive",
        description:
          "The CSP does not include a frame-ancestors directive, which controls which sites can embed this page in frames. This may leave the site vulnerable to clickjacking.",
        evidence: `CSP directives: ${[...directives.keys()].join(", ")}`,
        remediation: "Add 'frame-ancestors 'self'' or 'frame-ancestors 'none'' to the CSP.",
        cwe_id: "CWE-1021",
      })
    );
  }

  // Missing upgrade-insecure-requests
  if (!directives.has("upgrade-insecure-requests")) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "CSP Analysis",
        title: "CSP missing upgrade-insecure-requests",
        description:
          "The CSP does not include upgrade-insecure-requests, which would automatically upgrade HTTP requests to HTTPS.",
        evidence: `CSP directives: ${[...directives.keys()].join(", ")}`,
        remediation: "Add 'upgrade-insecure-requests' to the CSP.",
        cwe_id: "CWE-319",
      })
    );
  }

  // Missing base-uri
  if (!directives.has("base-uri")) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "CSP Analysis",
        title: "CSP missing base-uri restriction",
        description:
          "Without a base-uri directive, attackers who can inject HTML may use a <base> tag to change the base URL, redirecting relative URLs to a malicious server.",
        evidence: `CSP directives: ${[...directives.keys()].join(", ")}`,
        remediation: "Add 'base-uri 'self'' or 'base-uri 'none'' to the CSP.",
        cwe_id: "CWE-693",
      })
    );
  }

  // Missing form-action
  if (!directives.has("form-action")) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "CSP Analysis",
        title: "CSP missing form-action directive",
        description:
          "Without a form-action directive, forms on the page can submit data to any URL, which could be exploited if an attacker can inject or modify form elements.",
        evidence: `CSP directives: ${[...directives.keys()].join(", ")}`,
        remediation: "Add 'form-action 'self'' to restrict form submissions to same-origin.",
        cwe_id: "CWE-693",
      })
    );
  }

  return findings;
}

import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

export async function checkSubresource(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const isHttps = url.startsWith("https://");

  const resp = await safeFetch(url);
  const body = await resp.text();

  // Check script tags from CDNs without integrity
  const scriptRegex = /<script[^>]*src=["']([^"']+)["'][^>]*>/gi;
  const cdnScriptsNoIntegrity: string[] = [];
  let match: RegExpExecArray | null;

  while ((match = scriptRegex.exec(body)) !== null) {
    const tag = match[0];
    const src = match[1];

    // Check if it's an external CDN resource
    const isExternal =
      src.startsWith("http://") ||
      src.startsWith("https://") ||
      src.startsWith("//");

    if (isExternal) {
      const hasIntegrity = /integrity=["'][^"']+["']/i.test(tag);
      if (!hasIntegrity) {
        cdnScriptsNoIntegrity.push(src);
      }

      // Check for mixed content
      if (isHttps && src.startsWith("http://")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Subresource Integrity",
            title: "Mixed content: HTTP script on HTTPS page",
            description: `An HTTPS page loads a script over HTTP, which can be tampered with by a man-in-the-middle attacker.`,
            evidence: `<script src="${src}"> loaded on HTTPS page`,
            remediation: `Change the script source to use HTTPS: ${src.replace("http://", "https://")}`,
            cwe_id: "CWE-319",
          })
        );
      }
    }
  }

  // Check link tags (CSS) from CDNs without integrity
  const linkRegex = /<link[^>]*href=["']([^"']+)["'][^>]*>/gi;
  const cdnLinksNoIntegrity: string[] = [];

  while ((match = linkRegex.exec(body)) !== null) {
    const tag = match[0];
    const href = match[1];

    // Only check stylesheets
    if (!/rel=["']stylesheet["']/i.test(tag)) continue;

    const isExternal =
      href.startsWith("http://") ||
      href.startsWith("https://") ||
      href.startsWith("//");

    if (isExternal) {
      const hasIntegrity = /integrity=["'][^"']+["']/i.test(tag);
      if (!hasIntegrity) {
        cdnLinksNoIntegrity.push(href);
      }

      // Mixed content check for stylesheets
      if (isHttps && href.startsWith("http://")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Subresource Integrity",
            title: "Mixed content: HTTP stylesheet on HTTPS page",
            description: `An HTTPS page loads a stylesheet over HTTP, which can be tampered with by a man-in-the-middle attacker.`,
            evidence: `<link href="${href}"> loaded on HTTPS page`,
            remediation: `Change the stylesheet source to use HTTPS: ${href.replace("http://", "https://")}`,
            cwe_id: "CWE-319",
          })
        );
      }
    }
  }

  // Check other mixed content (images, iframes, etc.)
  if (isHttps) {
    const mixedPatterns = [
      { regex: /<img[^>]*src=["'](http:\/\/[^"']+)["'][^>]*>/gi, type: "image" },
      { regex: /<iframe[^>]*src=["'](http:\/\/[^"']+)["'][^>]*>/gi, type: "iframe" },
      { regex: /<audio[^>]*src=["'](http:\/\/[^"']+)["'][^>]*>/gi, type: "audio" },
      { regex: /<video[^>]*src=["'](http:\/\/[^"']+)["'][^>]*>/gi, type: "video" },
      { regex: /<source[^>]*src=["'](http:\/\/[^"']+)["'][^>]*>/gi, type: "media source" },
    ];

    for (const { regex, type } of mixedPatterns) {
      let m: RegExpExecArray | null;
      while ((m = regex.exec(body)) !== null) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Subresource Integrity",
            title: `Mixed content: HTTP ${type} on HTTPS page`,
            description: `An HTTPS page loads a ${type} over HTTP.`,
            evidence: `HTTP ${type} source: ${m[1].substring(0, 150)}`,
            remediation: `Update the ${type} source to use HTTPS.`,
            cwe_id: "CWE-319",
          })
        );
        break; // Report only once per type
      }
    }
  }

  // Report CDN resources without SRI
  const allNoIntegrity = [...cdnScriptsNoIntegrity, ...cdnLinksNoIntegrity];
  if (allNoIntegrity.length > 0) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Subresource Integrity",
        title: `${allNoIntegrity.length} external resource(s) without Subresource Integrity`,
        description:
          "External scripts or stylesheets are loaded without SRI (integrity attribute). If the CDN is compromised, malicious code could be injected.",
        evidence: allNoIntegrity.slice(0, 10).join("\n"),
        remediation:
          "Add integrity and crossorigin attributes to all external script and link tags. Generate hashes with: shasum -b -a 384 file.js | xxd -r -p | base64",
        cwe_id: "CWE-353",
      })
    );
  }

  return findings;
}

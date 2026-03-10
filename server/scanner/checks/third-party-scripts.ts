import type { Finding } from "../types";
import { makeFinding, safeFetch, extractDomain } from "../utils";

interface ExternalResource {
  url: string;
  domain: string;
  type: "script" | "stylesheet" | "iframe" | "image" | "other";
}

const KNOWN_CATEGORIES: Record<string, string[]> = {
  analytics: [
    "google-analytics.com", "googletagmanager.com", "analytics.google.com",
    "hotjar.com", "mixpanel.com", "segment.com", "heap.io", "heapanalytics.com",
    "amplitude.com", "plausible.io", "matomo.org", "clarity.ms",
  ],
  ads: [
    "googlesyndication.com", "doubleclick.net", "googleadservices.com",
    "adnxs.com", "criteo.com", "taboola.com", "outbrain.com",
  ],
  social: [
    "facebook.net", "facebook.com", "twitter.com", "platform.twitter.com",
    "linkedin.com", "instagram.com", "tiktok.com", "pinterest.com",
  ],
  cdn: [
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com",
    "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.bootcss.com",
    "fastly.net", "akamaihd.net", "cloudfront.net",
  ],
  payment: [
    "js.stripe.com", "checkout.stripe.com", "paypal.com", "paypalobjects.com",
    "braintreegateway.com", "square.com", "adyen.com",
  ],
  chat: [
    "intercom.io", "intercomcdn.com", "crisp.chat", "tawk.to",
    "zendesk.com", "zdassets.com", "drift.com", "livechatinc.com",
  ],
  fonts: [
    "fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net",
    "fast.fonts.net", "use.fontawesome.com",
  ],
};

function categorizeResource(domain: string): string {
  for (const [category, domains] of Object.entries(KNOWN_CATEGORIES)) {
    for (const knownDomain of domains) {
      if (domain === knownDomain || domain.endsWith(`.${knownDomain}`)) {
        return category;
      }
    }
  }
  return "unknown";
}

function extractExternalResources(html: string, baseUrl: string): ExternalResource[] {
  const resources: ExternalResource[] = [];
  const baseDomain = extractDomain(baseUrl);
  const seen = new Set<string>();

  const patterns: { regex: RegExp; type: ExternalResource["type"] }[] = [
    { regex: /<script[^>]+src=["']([^"']+)["']/gi, type: "script" },
    { regex: /<link[^>]+href=["']([^"']+)["'][^>]*rel=["']stylesheet["']/gi, type: "stylesheet" },
    { regex: /<link[^>]+rel=["']stylesheet["'][^>]*href=["']([^"']+)["']/gi, type: "stylesheet" },
    { regex: /<iframe[^>]+src=["']([^"']+)["']/gi, type: "iframe" },
    { regex: /<img[^>]+src=["']([^"']+)["']/gi, type: "image" },
  ];

  for (const { regex, type } of patterns) {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(html)) !== null) {
      try {
        const resolved = new URL(match[1], baseUrl);
        const domain = resolved.hostname;

        // Only include external resources
        if (domain !== baseDomain && !domain.endsWith(`.${baseDomain}`) && !seen.has(resolved.href)) {
          seen.add(resolved.href);
          resources.push({ url: resolved.href, domain, type });
        }
      } catch {
        // Invalid URL
      }
    }
  }

  return resources;
}

export async function checkThirdPartyScripts(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html: string;
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const resources = extractExternalResources(html, url);

  if (resources.length === 0) return findings;

  // Group by category
  const categories = new Map<string, ExternalResource[]>();
  for (const res of resources) {
    const cat = categorizeResource(res.domain);
    if (!categories.has(cat)) categories.set(cat, []);
    categories.get(cat)!.push(res);
  }

  // Check for scripts loaded over HTTP on an HTTPS page
  if (url.startsWith("https://")) {
    const httpScripts = resources.filter(
      (r) => r.type === "script" && r.url.startsWith("http://")
    );
    if (httpScripts.length > 0) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Third-Party Scripts",
          title: `${httpScripts.length} script(s) loaded over HTTP on HTTPS page`,
          description:
            "External scripts are loaded over unencrypted HTTP on an HTTPS page. This allows man-in-the-middle attackers to modify the scripts and execute arbitrary code in the context of the secure page.",
          evidence: httpScripts.slice(0, 5).map((s) => s.url).join("\n"),
          remediation:
            "Load all external scripts over HTTPS. Update script src URLs to use https:// or protocol-relative //.",
          cwe_id: "CWE-319",
        })
      );
    }
  }

  // Check for scripts from unknown/suspicious domains
  const unknownScripts = resources.filter(
    (r) => r.type === "script" && categorizeResource(r.domain) === "unknown"
  );
  if (unknownScripts.length > 0) {
    const unknownDomains = [...new Set(unknownScripts.map((s) => s.domain))];
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Third-Party Scripts",
        title: `${unknownScripts.length} script(s) from unrecognized domains`,
        description:
          "Scripts from unrecognized third-party domains are loaded. These could be legitimate but should be verified, as malicious scripts can steal user data, inject ads, or perform cryptomining.",
        evidence: `Unrecognized domains: ${unknownDomains.slice(0, 10).join(", ")}`,
        remediation:
          "Review all third-party scripts. Use Subresource Integrity (SRI) hashes and restrict with Content-Security-Policy.",
        cwe_id: "CWE-829",
      })
    );
  }

  // Too many third-party scripts
  const externalScripts = resources.filter((r) => r.type === "script");
  if (externalScripts.length > 15) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Third-Party Scripts",
        title: `High number of external scripts: ${externalScripts.length}`,
        description:
          "The page loads a large number of external scripts, increasing the attack surface. Each third-party script is a potential supply chain risk.",
        evidence: `${externalScripts.length} external scripts from ${new Set(externalScripts.map((s) => s.domain)).size} unique domains`,
        remediation:
          "Audit third-party scripts regularly. Remove unused scripts. Self-host critical dependencies. Use SRI hashes.",
        cwe_id: "CWE-829",
      })
    );
  }

  // External iframes
  const iframes = resources.filter((r) => r.type === "iframe");
  if (iframes.length > 0) {
    const iframeDomains = [...new Set(iframes.map((f) => f.domain))];
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Third-Party Scripts",
        title: `${iframes.length} external iframe(s) detected`,
        description:
          "The page embeds content from external domains via iframes. While often legitimate (ads, payments, social widgets), external iframes can pose security risks.",
        evidence: `Iframe sources: ${iframeDomains.slice(0, 10).join(", ")}`,
        remediation:
          "Ensure all iframes use the sandbox attribute where possible. Review iframe sources for trustworthiness.",
        cwe_id: "CWE-829",
      })
    );
  }

  // Summary of all external dependencies
  const uniqueDomains = [...new Set(resources.map((r) => r.domain))];
  const categorySummary = [...categories.entries()]
    .map(([cat, res]) => `${cat}: ${res.length}`)
    .join(", ");

  findings.push(
    makeFinding({
      severity: "INFO",
      category: "Third-Party Scripts",
      title: `${resources.length} external resources from ${uniqueDomains.length} domains`,
      description: `The page loads external resources from ${uniqueDomains.length} unique third-party domains. Categories: ${categorySummary}.`,
      evidence: `Domains: ${uniqueDomains.slice(0, 20).join(", ")}${uniqueDomains.length > 20 ? "..." : ""}`,
      remediation:
        "Regularly audit third-party dependencies. Use SRI for scripts/styles. Implement a strict CSP.",
      cwe_id: "CWE-829",
    })
  );

  return findings;
}

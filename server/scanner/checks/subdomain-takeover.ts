import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractDomain,
  runWithConcurrency,
} from "../utils";

const SUBDOMAINS_TO_CHECK = [
  "www", "mail", "blog", "shop", "dev", "staging", "api", "app",
  "cdn", "media", "assets", "static", "img", "docs", "wiki",
  "support", "status", "help", "portal", "admin",
];

interface TakeoverSignature {
  pattern: RegExp;
  service: string;
  fingerprint: string;
}

const TAKEOVER_SIGNATURES: TakeoverSignature[] = [
  {
    pattern: /\.s3[.-].*\.amazonaws\.com/i,
    service: "AWS S3",
    fingerprint: "NoSuchBucket",
  },
  {
    pattern: /\.herokuapp\.com/i,
    service: "Heroku",
    fingerprint: "No such app",
  },
  {
    pattern: /\.github\.io/i,
    service: "GitHub Pages",
    fingerprint: "There isn't a GitHub Pages site here",
  },
  {
    pattern: /\.azurewebsites\.net/i,
    service: "Azure",
    fingerprint: "not found",
  },
  {
    pattern: /\.cloudfront\.net/i,
    service: "CloudFront",
    fingerprint: "Bad Request",
  },
  {
    pattern: /\.pantheonsite\.io/i,
    service: "Pantheon",
    fingerprint: "404",
  },
  {
    pattern: /\.shopify\.com/i,
    service: "Shopify",
    fingerprint: "Sorry, this shop is currently unavailable",
  },
  {
    pattern: /\.surge\.sh/i,
    service: "Surge.sh",
    fingerprint: "project not found",
  },
  {
    pattern: /\.ghost\.io/i,
    service: "Ghost",
    fingerprint: "Site not found",
  },
  {
    pattern: /\.netlify\.app/i,
    service: "Netlify",
    fingerprint: "Not Found",
  },
  {
    pattern: /\.fly\.dev/i,
    service: "Fly.io",
    fingerprint: "not found",
  },
  {
    pattern: /\.vercel\.app/i,
    service: "Vercel",
    fingerprint: "NOT_FOUND",
  },
];

interface DnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DnsResponse {
  Status: number;
  Answer?: DnsAnswer[];
}

async function queryCname(subdomain: string): Promise<string | null> {
  try {
    const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(subdomain)}&type=CNAME`;
    const resp = await safeFetch(dohUrl, {
      headers: { Accept: "application/dns-json" },
    });
    const data: DnsResponse = await resp.json();

    if (data.Answer && data.Answer.length > 0) {
      // CNAME records have type 5
      const cname = data.Answer.find((a) => a.type === 5);
      if (cname) {
        return cname.data.replace(/\.$/, "");
      }
    }
    return null;
  } catch {
    return null;
  }
}

async function checkServiceTakeover(
  subdomain: string,
  cname: string
): Promise<{ vulnerable: boolean; service: string; evidence: string } | null> {
  for (const sig of TAKEOVER_SIGNATURES) {
    if (sig.pattern.test(cname)) {
      try {
        const resp = await safeFetch(`https://${subdomain}`, {
          redirect: "follow",
        });
        const body = await resp.text();

        if (body.includes(sig.fingerprint)) {
          return {
            vulnerable: true,
            service: sig.service,
            evidence: `CNAME points to ${cname} (${sig.service}). Response contains "${sig.fingerprint}" indicating the resource is unclaimed.`,
          };
        }

        // Also try HTTP
        const httpResp = await safeFetch(`http://${subdomain}`, {
          redirect: "follow",
        });
        const httpBody = await httpResp.text();

        if (httpBody.includes(sig.fingerprint)) {
          return {
            vulnerable: true,
            service: sig.service,
            evidence: `CNAME points to ${cname} (${sig.service}). HTTP response contains "${sig.fingerprint}" indicating the resource is unclaimed.`,
          };
        }
      } catch {
        // Connection failure to the CNAME target could also indicate a dangling record
        return {
          vulnerable: true,
          service: sig.service,
          evidence: `CNAME points to ${cname} (${sig.service}) but connection failed, suggesting the target resource no longer exists.`,
        };
      }

      // CNAME matches a vulnerable service pattern but the fingerprint was not found
      return {
        vulnerable: false,
        service: sig.service,
        evidence: `CNAME points to ${cname} (${sig.service}). Service appears active — no takeover fingerprint detected.`,
      };
    }
  }
  return null;
}

export async function checkSubdomainTakeover(
  url: string
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const domain = extractDomain(url);

  if (!domain || domain === "localhost" || /^[\d.]+$/.test(domain)) {
    return findings;
  }

  // Strip www prefix if present for base domain
  const baseDomain = domain.replace(/^www\./, "");

  const tasks = SUBDOMAINS_TO_CHECK.map((sub) => async () => {
    const subdomain = `${sub}.${baseDomain}`;
    const cname = await queryCname(subdomain);

    if (!cname) return;

    // Check if CNAME points to the same domain (not interesting)
    if (cname.endsWith(baseDomain)) return;

    const result = await checkServiceTakeover(subdomain, cname);

    if (result?.vulnerable) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Subdomain Takeover",
          title: `Dangling CNAME: ${subdomain} → ${cname} (${result.service})`,
          description: `The subdomain ${subdomain} has a CNAME record pointing to ${cname} on ${result.service}, but the target resource appears unclaimed. An attacker could register the resource on ${result.service} and serve malicious content on ${subdomain}, potentially stealing cookies, performing phishing, or bypassing CORS policies.`,
          evidence: result.evidence,
          remediation: `Remove the dangling DNS CNAME record for ${subdomain}, or reclaim the resource on ${result.service}. Regularly audit DNS records for stale entries pointing to deprovisioned services.`,
          cwe_id: "CWE-200",
        })
      );
    } else if (result && !result.vulnerable) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Subdomain Takeover",
          title: `External CNAME: ${subdomain} → ${cname} (${result.service})`,
          description: `The subdomain ${subdomain} has a CNAME record pointing to the external service ${result.service} (${cname}). While the service appears active, if the resource is ever deprovisioned without removing the DNS record, it could become vulnerable to subdomain takeover.`,
          evidence: result.evidence,
          remediation: `Monitor the DNS record for ${subdomain}. Ensure the ${result.service} resource is actively maintained. Remove the CNAME record when the service is no longer needed.`,
          cwe_id: "CWE-200",
        })
      );
    }
  });

  await runWithConcurrency(tasks, 5);

  return findings;
}

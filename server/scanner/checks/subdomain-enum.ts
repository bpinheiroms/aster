import type { Finding } from "../types";
import { makeFinding, extractDomain, runWithConcurrency } from "../utils";

const DOH_BASE = "https://cloudflare-dns.com/dns-query";

const COMMON_SUBDOMAINS = [
  "dev", "staging", "stage", "test", "qa", "uat", "sandbox", "beta", "alpha",
  "demo", "preview", "pre", "preprod", "admin", "api", "app", "auth", "cdn",
  "cms", "dashboard", "db", "docs", "git", "gitlab", "grafana", "internal",
  "jenkins", "jira", "kibana", "login", "mail", "monitor", "mx", "mysql",
  "new", "old", "portal", "redis", "sentry", "shop", "smtp", "sonar", "ssh",
  "stg", "vpn", "wiki", "www2",
];

const SENSITIVE_SUBDOMAINS = new Set([
  "dev", "staging", "stage", "test", "internal", "preprod", "qa", "uat",
  "sandbox", "admin", "db", "mysql", "redis", "jenkins", "gitlab", "grafana",
  "kibana", "sentry", "sonar", "ssh", "vpn",
]);

interface DnsResponse {
  Status: number;
  Answer?: { name: string; type: number; TTL: number; data: string }[];
}

async function resolveSub(sub: string, domain: string): Promise<{ sub: string; ips: string[] } | null> {
  const fqdn = `${sub}.${domain}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    const resp = await fetch(`${DOH_BASE}?name=${encodeURIComponent(fqdn)}&type=A`, {
      headers: { Accept: "application/dns-json" },
      signal: controller.signal,
    });
    const data = (await resp.json()) as DnsResponse;
    if (data.Status === 0 && data.Answer && data.Answer.length > 0) {
      const ips = data.Answer.filter((a) => a.type === 1).map((a) => a.data);
      if (ips.length > 0) return { sub, ips };
    }
    return null;
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkSubdomainEnum(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const domain = extractDomain(url);

  // Skip if domain is an IP address
  if (/^\d+\.\d+\.\d+\.\d+$/.test(domain)) return findings;

  // Strip www. prefix for subdomain enumeration
  const baseDomain = domain.replace(/^www\./, "");

  const tasks = COMMON_SUBDOMAINS.map((sub) => () => resolveSub(sub, baseDomain));
  const results = await runWithConcurrency(tasks, 10);

  const resolved: { sub: string; ips: string[] }[] = [];
  for (const r of results) {
    if (r.status === "fulfilled" && r.value) {
      resolved.push(r.value);
    }
  }

  if (resolved.length === 0) return findings;

  // Report sensitive subdomains as MEDIUM
  for (const entry of resolved) {
    if (SENSITIVE_SUBDOMAINS.has(entry.sub)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Subdomain Enumeration",
          title: `Sensitive subdomain found: ${entry.sub}.${baseDomain}`,
          description: `The subdomain '${entry.sub}.${baseDomain}' resolves to an IP address. Exposed development, staging, or internal subdomains increase the attack surface and may contain less-hardened services.`,
          evidence: `${entry.sub}.${baseDomain} -> ${entry.ips.join(", ")}`,
          remediation:
            "Restrict access to internal/development subdomains using VPN, IP allowlisting, or remove public DNS records if not needed.",
          cwe_id: "CWE-200",
        })
      );
    } else {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Subdomain Enumeration",
          title: `Subdomain resolved: ${entry.sub}.${baseDomain}`,
          description: `The subdomain '${entry.sub}.${baseDomain}' resolves to an IP address.`,
          evidence: `${entry.sub}.${baseDomain} -> ${entry.ips.join(", ")}`,
          remediation: "Review all public subdomains and ensure they are intentionally exposed.",
          cwe_id: "CWE-200",
        })
      );
    }
  }

  // Summary finding if many subdomains found
  if (resolved.length > 10) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Subdomain Enumeration",
        title: `Large attack surface: ${resolved.length} subdomains discovered`,
        description: `${resolved.length} subdomains were discovered through enumeration. A large number of subdomains increases the attack surface.`,
        evidence: `Subdomains found: ${resolved.map((r) => r.sub).join(", ")}`,
        remediation:
          "Audit all subdomains regularly. Remove unused subdomains and restrict access to internal services.",
        cwe_id: "CWE-200",
      })
    );
  }

  return findings;
}

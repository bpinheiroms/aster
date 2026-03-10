import type { Finding } from "../types";
import { makeFinding, extractDomain, safeFetch } from "../utils";

const DOH_BASE = "https://cloudflare-dns.com/dns-query";

interface DnsResponse {
  Status: number;
  Answer?: { name: string; type: number; TTL: number; data: string }[];
}

async function queryDns(name: string, type: string): Promise<DnsResponse> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    const resp = await fetch(`${DOH_BASE}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { Accept: "application/dns-json" },
      signal: controller.signal,
    });
    return (await resp.json()) as DnsResponse;
  } catch {
    return { Status: -1 };
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkEmailSecurity(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const domain = extractDomain(url);

  if (/^\d+\.\d+\.\d+\.\d+$/.test(domain)) return findings;

  const baseDomain = domain.replace(/^www\./, "");

  const [mtaStsResult, bimiResult, tlsRptResult, spfResult, dmarcResult, mxResult] =
    await Promise.allSettled([
      // MTA-STS
      (async () => {
        try {
          const resp = await safeFetch(`https://mta-sts.${baseDomain}/.well-known/mta-sts.txt`);
          if (resp.ok) {
            const text = await resp.text();
            return { found: true, content: text.substring(0, 500) };
          }
          return { found: false, content: "" };
        } catch {
          return { found: false, content: "" };
        }
      })(),

      // BIMI
      queryDns(`default._bimi.${baseDomain}`, "TXT"),

      // TLS-RPT
      queryDns(`_smtp._tls.${baseDomain}`, "TXT"),

      // SPF (deeper analysis)
      queryDns(baseDomain, "TXT"),

      // DMARC (deeper analysis)
      queryDns(`_dmarc.${baseDomain}`, "TXT"),

      // MX records
      queryDns(baseDomain, "MX"),
    ]);

  // MTA-STS
  if (mtaStsResult.status === "fulfilled") {
    const { found, content } = mtaStsResult.value;
    if (found) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Email Security",
          title: "MTA-STS policy found",
          description:
            "MTA-STS (Mail Transfer Agent Strict Transport Security) is configured, enforcing TLS for inbound email.",
          evidence: `MTA-STS policy: ${content.substring(0, 200)}`,
          remediation: "No action needed. Ensure the policy is set to 'enforce' mode.",
          cwe_id: "CWE-319",
        })
      );
    } else {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "Email Security",
          title: "Missing MTA-STS policy",
          description:
            "No MTA-STS policy found. MTA-STS enforces TLS encryption for incoming email, preventing downgrade attacks.",
          evidence: `No policy at https://mta-sts.${baseDomain}/.well-known/mta-sts.txt`,
          remediation:
            "Configure MTA-STS by hosting a policy file and adding a _mta-sts DNS TXT record.",
          cwe_id: "CWE-319",
        })
      );
    }
  }

  // BIMI
  if (bimiResult.status === "fulfilled") {
    const resp = bimiResult.value;
    const bimiRecords = resp.Answer?.filter((a) => a.data.includes("v=BIMI1"));
    if (!bimiRecords || bimiRecords.length === 0) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Email Security",
          title: "No BIMI record found",
          description:
            "Brand Indicators for Message Identification (BIMI) is not configured. BIMI displays your brand logo in supporting email clients.",
          evidence: `No BIMI TXT record at default._bimi.${baseDomain}`,
          remediation:
            "Consider adding a BIMI record after implementing DMARC with p=quarantine or p=reject.",
          cwe_id: "CWE-290",
        })
      );
    } else {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Email Security",
          title: "BIMI record found",
          description: "BIMI is configured, allowing brand logos in email clients.",
          evidence: `BIMI record: ${bimiRecords[0].data}`,
          remediation: "No action needed.",
          cwe_id: "CWE-290",
        })
      );
    }
  }

  // TLS-RPT
  if (tlsRptResult.status === "fulfilled") {
    const resp = tlsRptResult.value;
    const tlsRptRecords = resp.Answer?.filter((a) => a.data.includes("v=TLSRPTv1"));
    if (!tlsRptRecords || tlsRptRecords.length === 0) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Email Security",
          title: "No TLS-RPT record found",
          description:
            "SMTP TLS Reporting is not configured. TLS-RPT provides reports about TLS connection failures for email delivery.",
          evidence: `No TLS-RPT TXT record at _smtp._tls.${baseDomain}`,
          remediation:
            "Add a TLS-RPT DNS TXT record to receive reports about email TLS failures.",
          cwe_id: "CWE-319",
        })
      );
    } else {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Email Security",
          title: "TLS-RPT record found",
          description: "SMTP TLS Reporting is configured, providing visibility into email TLS failures.",
          evidence: `TLS-RPT record: ${tlsRptRecords[0].data}`,
          remediation: "No action needed. Review reports regularly.",
          cwe_id: "CWE-319",
        })
      );
    }
  }

  // Deep SPF analysis
  if (spfResult.status === "fulfilled") {
    const resp = spfResult.value;
    const spfRecords = resp.Answer?.filter((a) => a.data.includes("v=spf1"));
    if (spfRecords && spfRecords.length > 0) {
      const spfData = spfRecords[0].data;

      if (spfData.includes("+all")) {
        findings.push(
          makeFinding({
            severity: "CRITICAL",
            category: "Email Security",
            title: "SPF record allows any sender (+all)",
            description:
              "The SPF record uses '+all', which explicitly allows any server to send email on behalf of this domain. This completely nullifies SPF protection.",
            evidence: `SPF record: ${spfData}`,
            remediation:
              "Immediately change '+all' to '-all' (hard fail) after listing all legitimate sending sources.",
            cwe_id: "CWE-290",
          })
        );
      } else if (spfData.includes("~all")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Email Security",
            title: "SPF record uses softfail (~all)",
            description:
              "The SPF record uses '~all' (softfail), which marks unauthorized senders as suspicious but doesn't reject them. This provides weaker protection than '-all' (hard fail).",
            evidence: `SPF record: ${spfData}`,
            remediation:
              "Consider upgrading from '~all' to '-all' for stricter email authentication.",
            cwe_id: "CWE-290",
          })
        );
      }

      // Check for too many DNS lookups (SPF has a 10-lookup limit)
      const lookupMechanisms = (spfData.match(/\b(include:|a:|mx:|ptr:|redirect=)/gi) ?? []).length;
      if (lookupMechanisms > 8) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Email Security",
            title: "SPF record may exceed DNS lookup limit",
            description: `The SPF record contains ${lookupMechanisms} mechanisms that require DNS lookups. SPF has a limit of 10 DNS lookups; exceeding this causes SPF to fail.`,
            evidence: `SPF record: ${spfData}\nEstimated DNS lookups: ${lookupMechanisms}+`,
            remediation:
              "Flatten the SPF record by replacing includes with direct IP ranges where possible.",
            cwe_id: "CWE-290",
          })
        );
      }
    }
  }

  // Deep DMARC analysis
  if (dmarcResult.status === "fulfilled") {
    const resp = dmarcResult.value;
    const dmarcRecords = resp.Answer?.filter((a) => a.data.includes("v=DMARC1"));
    if (dmarcRecords && dmarcRecords.length > 0) {
      const dmarcData = dmarcRecords[0].data;

      if (dmarcData.includes("p=none")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Email Security",
            title: "DMARC policy is 'none' (no enforcement)",
            description:
              "The DMARC policy is set to 'none', which only monitors but does not block spoofed emails. Attackers can still spoof emails from this domain.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation:
              "Progress DMARC policy from p=none to p=quarantine, then p=reject after reviewing reports.",
            cwe_id: "CWE-290",
          })
        );
      } else if (dmarcData.includes("p=quarantine")) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Email Security",
            title: "DMARC policy is 'quarantine'",
            description:
              "The DMARC policy quarantines (spam-folders) unauthenticated emails. This is good but 'reject' provides stronger protection.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation:
              "Consider upgrading to p=reject for maximum protection against email spoofing.",
            cwe_id: "CWE-290",
          })
        );
      }

      // Check for missing rua (aggregate reports)
      if (!dmarcData.includes("rua=")) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Email Security",
            title: "DMARC missing aggregate reporting (rua)",
            description:
              "The DMARC record does not include a 'rua' tag for aggregate reports. Without reports, you cannot monitor email authentication failures.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation:
              "Add rua=mailto:dmarc-reports@yourdomain.com to receive DMARC aggregate reports.",
            cwe_id: "CWE-290",
          })
        );
      }

      // Check subdomain policy
      if (!dmarcData.includes("sp=")) {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "Email Security",
            title: "DMARC has no explicit subdomain policy",
            description:
              "The DMARC record does not include an 'sp' (subdomain policy) tag. Subdomains inherit the main policy, but an explicit policy provides clarity.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation: "Consider adding sp=reject to explicitly protect subdomains.",
            cwe_id: "CWE-290",
          })
        );
      }
    }
  }

  // MX record analysis
  if (mxResult.status === "fulfilled") {
    const resp = mxResult.value;
    const mxRecords = resp.Answer?.filter((a) => a.type === 15) ?? [];

    if (mxRecords.length > 0) {
      // Check for wildcard MX
      const wildcardMx = mxRecords.filter((a) => a.data.includes("*."));
      if (wildcardMx.length > 0) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Email Security",
            title: "Wildcard MX record detected",
            description:
              "A wildcard MX record was found. This is unusual and could indicate a misconfiguration that accepts mail for any subdomain.",
            evidence: `MX records: ${mxRecords.map((a) => a.data).join(", ")}`,
            remediation: "Review and remove wildcard MX records unless they are intentional.",
            cwe_id: "CWE-290",
          })
        );
      }
    }
  }

  return findings;
}

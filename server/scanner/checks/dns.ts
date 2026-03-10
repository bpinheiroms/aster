import type { Finding } from "../types";
import { makeFinding, extractDomain } from "../utils";

const DOH_BASE = "https://cloudflare-dns.com/dns-query";

interface DnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DnsResponse {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean; // DNSSEC authenticated
  CD: boolean;
  Question: { name: string; type: number }[];
  Answer?: DnsAnswer[];
  Authority?: DnsAnswer[];
}

async function queryDns(name: string, type: string): Promise<DnsResponse> {
  const url = `${DOH_BASE}?name=${encodeURIComponent(name)}&type=${type}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const resp = await fetch(url, {
      headers: { Accept: "application/dns-json" },
      signal: controller.signal,
    });
    return (await resp.json()) as DnsResponse;
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkDns(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const domain = extractDomain(url);

  // Run DNS checks in parallel
  const [spfResult, dmarcResult, dnssecResult] = await Promise.allSettled([
    // SPF check
    queryDns(domain, "TXT"),
    // DMARC check
    queryDns(`_dmarc.${domain}`, "TXT"),
    // DNSSEC check
    queryDns(domain, "A"),
  ]);

  // SPF
  if (spfResult.status === "fulfilled") {
    const resp = spfResult.value;
    const spfRecords = resp.Answer?.filter((a) =>
      a.data.includes("v=spf1")
    );

    if (!spfRecords || spfRecords.length === 0) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "DNS Security",
          title: "Missing SPF record",
          description:
            "No SPF (Sender Policy Framework) record found for this domain. Without SPF, attackers can spoof emails from this domain.",
          evidence: `No TXT record containing 'v=spf1' found for ${domain}`,
          remediation:
            'Add an SPF TXT record, e.g.: "v=spf1 mx -all" or more specific to your mail setup.',
          cwe_id: "CWE-290",
        })
      );
    } else {
      const spfData = spfRecords[0].data;
      // Check for permissive SPF
      if (spfData.includes("+all") || spfData.includes("?all")) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "DNS Security",
            title: "Permissive SPF record",
            description:
              "The SPF record uses +all or ?all, which allows any server to send mail on behalf of this domain.",
            evidence: `SPF record: ${spfData}`,
            remediation:
              'Tighten the SPF record to use "-all" (fail) or "~all" (softfail).',
            cwe_id: "CWE-290",
          })
        );
      } else {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "DNS Security",
            title: "SPF record found",
            description: "An SPF record is configured for email authentication.",
            evidence: `SPF record: ${spfData}`,
            remediation: "No action needed. Review periodically to ensure accuracy.",
            cwe_id: "CWE-290",
          })
        );
      }
    }
  }

  // DMARC
  if (dmarcResult.status === "fulfilled") {
    const resp = dmarcResult.value;
    const dmarcRecords = resp.Answer?.filter((a) =>
      a.data.includes("v=DMARC1")
    );

    if (!dmarcRecords || dmarcRecords.length === 0) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "DNS Security",
          title: "Missing DMARC record",
          description:
            "No DMARC record found for this domain. DMARC helps prevent email spoofing by specifying how to handle unauthenticated emails.",
          evidence: `No TXT record containing 'v=DMARC1' found for _dmarc.${domain}`,
          remediation:
            'Add a DMARC TXT record at _dmarc.yourdomain.com, e.g.: "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com"',
          cwe_id: "CWE-290",
        })
      );
    } else {
      const dmarcData = dmarcRecords[0].data;
      if (dmarcData.includes("p=none")) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "DNS Security",
            title: "DMARC policy set to none (monitor only)",
            description:
              "The DMARC policy is set to 'none', meaning unauthenticated emails are not rejected. This provides visibility but not enforcement.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation:
              "Gradually move the DMARC policy from p=none to p=quarantine and then p=reject.",
            cwe_id: "CWE-290",
          })
        );
      } else {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "DNS Security",
            title: "DMARC record found",
            description: "A DMARC record is configured for email authentication.",
            evidence: `DMARC record: ${dmarcData}`,
            remediation: "No action needed. Review periodically.",
            cwe_id: "CWE-290",
          })
        );
      }
    }
  }

  // DNSSEC
  if (dnssecResult.status === "fulfilled") {
    const resp = dnssecResult.value;
    if (!resp.AD) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "DNS Security",
          title: "DNSSEC not validated",
          description:
            "DNSSEC validation is not confirmed for this domain. DNSSEC protects against DNS spoofing attacks.",
          evidence: `DNS response AD (Authenticated Data) flag is false for ${domain}`,
          remediation:
            "Enable DNSSEC for the domain with your DNS registrar and hosting provider.",
          cwe_id: "CWE-290",
        })
      );
    } else {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "DNS Security",
          title: "DNSSEC is enabled",
          description: "DNSSEC is validated for this domain, providing protection against DNS spoofing.",
          evidence: `DNS response AD flag is true for ${domain}`,
          remediation: "No action needed.",
          cwe_id: "CWE-290",
        })
      );
    }
  }

  return findings;
}

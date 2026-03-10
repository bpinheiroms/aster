import type { Finding } from "../types";
import { makeFinding, extractDomain, safeFetch } from "../utils";

interface CrtShEntry {
  id: number;
  issuer_ca_id: number;
  issuer_name: string;
  common_name: string;
  name_value: string;
  not_before: string;
  not_after: string;
  serial_number: string;
}

export async function checkSslCert(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const domain = extractDomain(url);

  if (/^\d+\.\d+\.\d+\.\d+$/.test(domain)) return findings;

  const [tlsResult, crtShResult, wwwResult] = await Promise.allSettled([
    // Check for TLS errors (self-signed, expired, etc.)
    (async () => {
      try {
        const httpsUrl = url.startsWith("https://") ? url : `https://${domain}`;
        await safeFetch(httpsUrl);
        return { ok: true, error: null };
      } catch (err: any) {
        return { ok: false, error: err?.message ?? String(err) };
      }
    })(),

    // Query crt.sh for certificate transparency logs
    (async () => {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8_000);
      try {
        const resp = await fetch(
          `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
          { signal: controller.signal }
        );
        if (!resp.ok) return [];
        const data = (await resp.json()) as CrtShEntry[];
        return data.slice(0, 200); // Limit to 200 entries
      } catch {
        return [];
      } finally {
        clearTimeout(timeout);
      }
    })(),

    // Check www vs non-www cert validity
    (async () => {
      const results: { www: boolean; nonWww: boolean } = { www: false, nonWww: false };
      try {
        await safeFetch(`https://www.${domain.replace(/^www\./, "")}`);
        results.www = true;
      } catch { /* ignore */ }
      try {
        await safeFetch(`https://${domain.replace(/^www\./, "")}`);
        results.nonWww = true;
      } catch { /* ignore */ }
      return results;
    })(),
  ]);

  // TLS error check
  if (tlsResult.status === "fulfilled" && !tlsResult.value.ok) {
    const errMsg = tlsResult.value.error ?? "";
    if (/self.signed|self_signed/i.test(errMsg)) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "SSL/TLS Certificate",
          title: "Self-signed SSL certificate detected",
          description:
            "The server uses a self-signed certificate, which provides no trust verification and will trigger browser warnings.",
          evidence: `TLS error: ${errMsg}`,
          remediation: "Replace with a certificate from a trusted Certificate Authority (e.g., Let's Encrypt).",
          cwe_id: "CWE-295",
        })
      );
    } else if (/expired|CERT_HAS_EXPIRED/i.test(errMsg)) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "SSL/TLS Certificate",
          title: "Expired SSL certificate",
          description: "The server's SSL certificate has expired, causing trust warnings for visitors.",
          evidence: `TLS error: ${errMsg}`,
          remediation: "Renew the SSL certificate immediately.",
          cwe_id: "CWE-295",
        })
      );
    } else if (/certificate|tls|ssl/i.test(errMsg)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "SSL/TLS Certificate",
          title: "SSL/TLS certificate issue detected",
          description: "A TLS-related error occurred when connecting to the server.",
          evidence: `TLS error: ${errMsg}`,
          remediation: "Investigate and resolve the certificate issue.",
          cwe_id: "CWE-295",
        })
      );
    }
  }

  // Certificate transparency analysis
  if (crtShResult.status === "fulfilled" && crtShResult.value.length > 0) {
    const certs = crtShResult.value;

    // Check for wildcard certificates
    const wildcardCerts = certs.filter(
      (c) => c.common_name.startsWith("*.") || c.name_value.includes("*.")
    );
    if (wildcardCerts.length > 0) {
      const uniqueWildcards = [...new Set(wildcardCerts.map((c) => c.common_name))].slice(0, 5);
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "SSL/TLS Certificate",
          title: "Wildcard SSL certificates in use",
          description:
            "Wildcard certificates cover all subdomains. If the private key is compromised, all subdomains are affected.",
          evidence: `Wildcard certs: ${uniqueWildcards.join(", ")}`,
          remediation:
            "Consider using individual certificates for critical subdomains to limit blast radius.",
          cwe_id: "CWE-295",
        })
      );
    }

    // Check for recently issued certificates (last 7 days)
    const now = Date.now();
    const sevenDaysAgo = now - 7 * 24 * 60 * 60 * 1000;
    const recentCerts = certs.filter((c) => {
      try {
        return new Date(c.not_before).getTime() > sevenDaysAgo;
      } catch {
        return false;
      }
    });

    if (recentCerts.length > 5) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "SSL/TLS Certificate",
          title: `${recentCerts.length} certificates issued in the last 7 days`,
          description:
            "A high number of recently issued certificates may indicate frequent rotation, automated issuance, or potential unauthorized certificate creation.",
          evidence: `Recent certificates: ${recentCerts.length} in the last 7 days`,
          remediation:
            "Verify that all recently issued certificates are authorized. Consider setting up Certificate Transparency monitoring.",
          cwe_id: "CWE-295",
        })
      );
    }

    // Discover unexpected subdomains from CT logs
    const uniqueNames = new Set<string>();
    for (const cert of certs) {
      for (const name of cert.name_value.split("\n")) {
        const trimmed = name.trim().replace(/^\*\./, "");
        if (trimmed && trimmed.endsWith(domain.replace(/^www\./, ""))) {
          uniqueNames.add(trimmed);
        }
      }
    }

    if (uniqueNames.size > 20) {
      const subdomainList = [...uniqueNames].slice(0, 30).join(", ");
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "SSL/TLS Certificate",
          title: `${uniqueNames.size} unique hostnames found in certificate transparency logs`,
          description:
            "Certificate transparency logs reveal hostnames that have had certificates issued. This can expose internal services and forgotten subdomains.",
          evidence: `Sample hostnames: ${subdomainList}${uniqueNames.size > 30 ? "..." : ""}`,
          remediation:
            "Review discovered hostnames and ensure no internal or sensitive services are unintentionally exposed.",
          cwe_id: "CWE-200",
        })
      );
    }

    // Check for expired certs still in CT logs (recently expired)
    const thirtyDaysAgo = now - 30 * 24 * 60 * 60 * 1000;
    const recentlyExpired = certs.filter((c) => {
      try {
        const expiry = new Date(c.not_after).getTime();
        return expiry < now && expiry > thirtyDaysAgo;
      } catch {
        return false;
      }
    });

    if (recentlyExpired.length > 0) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "SSL/TLS Certificate",
          title: `${recentlyExpired.length} certificates expired in the last 30 days`,
          description:
            "Recently expired certificates were found in CT logs. Ensure renewals are automated.",
          evidence: `Recently expired: ${recentlyExpired.length} certificates`,
          remediation: "Set up automated certificate renewal (e.g., certbot) and monitoring alerts.",
          cwe_id: "CWE-295",
        })
      );
    }
  }

  // www vs non-www certificate check
  if (wwwResult.status === "fulfilled") {
    const { www, nonWww } = wwwResult.value;
    if (www && !nonWww) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "SSL/TLS Certificate",
          title: "Non-www domain lacks valid SSL certificate",
          description: `The www version of the site has a valid certificate, but the non-www version does not.`,
          evidence: `www.${domain.replace(/^www\./, "")}: valid, ${domain.replace(/^www\./, "")}: invalid or unreachable`,
          remediation: "Ensure both www and non-www versions have valid SSL certificates.",
          cwe_id: "CWE-295",
        })
      );
    } else if (!www && nonWww) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "SSL/TLS Certificate",
          title: "WWW domain lacks valid SSL certificate",
          description: `The non-www version of the site has a valid certificate, but the www version does not.`,
          evidence: `${domain.replace(/^www\./, "")}: valid, www.${domain.replace(/^www\./, "")}: invalid or unreachable`,
          remediation: "Ensure both www and non-www versions have valid SSL certificates.",
          cwe_id: "CWE-295",
        })
      );
    }
  }

  return findings;
}

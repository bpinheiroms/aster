import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

interface WafSignature {
  name: string;
  headers?: { key: string; pattern: RegExp }[];
  cookies?: RegExp[];
  bodyPattern?: RegExp;
}

const WAF_SIGNATURES: WafSignature[] = [
  {
    name: "Cloudflare",
    headers: [
      { key: "server", pattern: /cloudflare/i },
      { key: "cf-ray", pattern: /.+/ },
      { key: "cf-cache-status", pattern: /.+/ },
    ],
    cookies: [/__cfduid/i, /__cf_bm/i, /cf_clearance/i],
  },
  {
    name: "Akamai",
    headers: [
      { key: "server", pattern: /akamai/i },
      { key: "x-akamai-transformed", pattern: /.+/ },
      { key: "x-akamai-request-id", pattern: /.+/ },
    ],
    cookies: [/akamai_/i, /AkamaiEdge/i],
  },
  {
    name: "Imperva/Incapsula",
    headers: [
      { key: "x-cdn", pattern: /imperva|incapsula/i },
      { key: "x-iinfo", pattern: /.+/ },
    ],
    cookies: [/incap_ses_/i, /visid_incap_/i],
  },
  {
    name: "Sucuri",
    headers: [
      { key: "x-sucuri-id", pattern: /.+/ },
      { key: "server", pattern: /sucuri/i },
      { key: "x-sucuri-cache", pattern: /.+/ },
    ],
  },
  {
    name: "AWS WAF",
    headers: [
      { key: "x-amzn-requestid", pattern: /.+/ },
      { key: "x-amz-cf-id", pattern: /.+/ },
    ],
    cookies: [/awsalb/i, /awsalbcors/i],
  },
  {
    name: "Fastly",
    headers: [
      { key: "x-fastly-request-id", pattern: /.+/ },
      { key: "via", pattern: /varnish/i },
      { key: "x-served-by", pattern: /cache-/i },
    ],
  },
  {
    name: "ModSecurity",
    headers: [{ key: "server", pattern: /mod_security|modsecurity/i }],
  },
  {
    name: "F5 BIG-IP",
    headers: [{ key: "server", pattern: /big-?ip/i }],
    cookies: [/BIGipServer/i],
  },
  {
    name: "Barracuda",
    headers: [{ key: "server", pattern: /barracuda/i }],
    cookies: [/barra_counter_session/i],
  },
  {
    name: "DDoS-Guard",
    headers: [{ key: "server", pattern: /ddos-guard/i }],
  },
  {
    name: "Vercel Edge",
    headers: [
      { key: "x-vercel-id", pattern: /.+/ },
      { key: "server", pattern: /vercel/i },
    ],
  },
];

export async function checkWafDetection(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Normal request
  let normalResp: Response;
  try {
    normalResp = await safeFetch(url);
  } catch {
    return findings;
  }

  const detectedWafs: string[] = [];

  // Check headers and cookies for WAF signatures
  const setCookie = normalResp.headers.get("set-cookie") ?? "";
  const allCookies = setCookie;

  for (const sig of WAF_SIGNATURES) {
    let matched = false;

    if (sig.headers) {
      for (const { key, pattern } of sig.headers) {
        const val = normalResp.headers.get(key);
        if (val && pattern.test(val)) {
          matched = true;
          break;
        }
      }
    }

    if (!matched && sig.cookies) {
      for (const cookiePattern of sig.cookies) {
        if (cookiePattern.test(allCookies)) {
          matched = true;
          break;
        }
      }
    }

    if (matched) {
      detectedWafs.push(sig.name);
    }
  }

  // Send a request with a malicious-looking payload to detect WAF blocking
  let wafBlocked = false;
  try {
    const xssPayload = `<script>alert('XSS')</script>`;
    const separator = url.includes("?") ? "&" : "?";
    const maliciousUrl = `${url}${separator}test=${encodeURIComponent(xssPayload)}`;
    const malResp = await safeFetch(maliciousUrl);
    const malBody = await malResp.text();

    // WAF typically returns 403, 406, or a block page
    if (
      malResp.status === 403 ||
      malResp.status === 406 ||
      malResp.status === 429 ||
      /blocked|firewall|security\s*check|access\s*denied|waf|captcha/i.test(malBody)
    ) {
      wafBlocked = true;
      if (detectedWafs.length === 0) {
        detectedWafs.push("Unknown WAF (detected via blocking behavior)");
      }
    }
  } catch {
    // Request failed, might be WAF blocking
  }

  if (detectedWafs.length > 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WAF Detection",
        title: `Web Application Firewall detected: ${detectedWafs.join(", ")}`,
        description: `A Web Application Firewall (WAF) was detected protecting the application. WAFs provide an additional layer of defense against common web attacks.`,
        evidence: `Detected WAF(s): ${detectedWafs.join(", ")}${wafBlocked ? "\nMalicious request was blocked" : ""}`,
        remediation:
          "WAF detection is informational. Ensure WAF rules are kept up to date and not relied upon as the sole security control.",
        cwe_id: "CWE-693",
      })
    );
  } else {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "WAF Detection",
        title: "No Web Application Firewall detected",
        description:
          "No WAF was detected protecting the application. A WAF provides an important defense-in-depth layer against common web attacks like XSS, SQLi, and DDoS.",
        evidence:
          "No WAF signatures detected in response headers, cookies, or blocking behavior.",
        remediation:
          "Consider deploying a Web Application Firewall (e.g., Cloudflare, AWS WAF, ModSecurity) in front of the application.",
        cwe_id: "CWE-693",
      })
    );
  }

  return findings;
}

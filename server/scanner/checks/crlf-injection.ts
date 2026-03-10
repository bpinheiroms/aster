import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
} from "../utils";

const CRLF_PAYLOADS = [
  {
    payload: "%0d%0aInjected-Header:true",
    checkHeader: "injected-header",
    checkValue: "true",
    desc: "header injection via CRLF",
  },
  {
    payload: "%0d%0a%0d%0a<html>injected</html>",
    checkBody: "<html>injected</html>",
    desc: "HTTP response splitting via CRLF",
  },
];

interface ParamTarget {
  baseUrl: string;
  paramName: string;
  originalValue: string;
}

function extractParamTargets(urls: string[]): ParamTarget[] {
  const targets: ParamTarget[] = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      for (const [name, value] of parsed.searchParams) {
        const key = `${parsed.origin}${parsed.pathname}:${name}`;
        if (!seen.has(key)) {
          seen.add(key);
          targets.push({
            baseUrl: `${parsed.origin}${parsed.pathname}`,
            paramName: name,
            originalValue: value,
          });
        }
      }
    } catch {
      // Skip
    }
  }
  return targets;
}

export async function checkCrlfInjection(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedParams = new Set<string>();

  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const discoveredUrls = extractLinksWithParams(html, url);
  try {
    const parsed = new URL(url);
    if (parsed.search) discoveredUrls.push(url);
  } catch {
    // Skip
  }

  const targets = extractParamTargets(discoveredUrls);

  // Also test the base URL path directly
  const tasks: (() => Promise<void>)[] = [];

  // Test CRLF on discovered URL params
  for (const target of targets) {
    const key = `${target.baseUrl}:${target.paramName}`;

    for (const crlfPayload of CRLF_PAYLOADS) {
      tasks.push(async () => {
        if (reportedParams.has(key)) return;
        try {
          // Construct URL manually to avoid double encoding
          const testUrl = `${target.baseUrl}?${target.paramName}=${encodeURIComponent(target.originalValue)}${crlfPayload.payload}`;
          const resp = await safeFetch(testUrl, { redirect: "manual" });

          // Check for injected header
          if (crlfPayload.checkHeader) {
            const headerValue = resp.headers.get(crlfPayload.checkHeader);
            if (headerValue === crlfPayload.checkValue) {
              reportedParams.add(key);
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "CRLF Injection",
                  title: `CRLF injection (${crlfPayload.desc}) via "${target.paramName}" parameter`,
                  description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to CRLF injection. An attacker can inject arbitrary HTTP headers into the response, potentially enabling session fixation, XSS, or cache poisoning.`,
                  evidence: `GET ${testUrl} - Injected header "${crlfPayload.checkHeader}: ${crlfPayload.checkValue}" was present in the response.`,
                  remediation:
                    "Sanitize user input by removing or encoding CR (\\r) and LF (\\n) characters. Use framework-provided URL encoding functions.",
                  cwe_id: "CWE-113",
                })
              );
              return;
            }
          }

          // Check for response splitting
          if (crlfPayload.checkBody) {
            const body = await resp.text();
            if (body.includes(crlfPayload.checkBody)) {
              reportedParams.add(key);
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "CRLF Injection",
                  title: `HTTP response splitting via "${target.paramName}" parameter`,
                  description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to HTTP response splitting. An attacker can inject a complete HTTP response body, potentially serving malicious content.`,
                  evidence: `GET ${testUrl} - Injected HTML body was found in the response.`,
                  remediation:
                    "Sanitize all user input used in HTTP headers. Remove CR and LF characters from input. Use URL encoding for redirect targets.",
                  cwe_id: "CWE-113",
                })
              );
              return;
            }
          }
        } catch {
          // Skip
        }
      });
    }
  }

  // Also test CRLF directly on the URL path
  tasks.push(async () => {
    try {
      const baseUrl = url.replace(/\/$/, "");
      const testUrl = `${baseUrl}/%0d%0aInjected-Header:true`;
      const resp = await safeFetch(testUrl, { redirect: "manual" });
      const headerValue = resp.headers.get("injected-header");
      if (headerValue === "true") {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "CRLF Injection",
            title: "CRLF injection via URL path",
            description:
              "The application is vulnerable to CRLF injection in the URL path. An attacker can inject arbitrary HTTP headers into the response.",
            evidence: `GET ${testUrl} - Injected header "Injected-Header: true" was present in the response.`,
            remediation:
              "Sanitize URL path input by removing or encoding CR and LF characters. Ensure the web server properly validates request paths.",
            cwe_id: "CWE-113",
          })
        );
      }
    } catch {
      // Skip
    }
  });

  await runWithConcurrency(tasks, 10);
  return findings;
}

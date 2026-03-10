import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const TRAVERSAL_PAYLOADS = [
  "../../../etc/passwd",
  "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
  "....//....//....//etc/passwd",
  "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
];

const SUCCESS_INDICATORS = [
  /root:x:\d+:\d+/,
  /daemon:x:\d+/,
  /bin\/bash/,
  /bin\/sh/,
  /\[boot loader\]/i,
  /\[operating systems\]/i,
  /# localhost/,
  /127\.0\.0\.1\s+localhost/,
];

// FILE_PARAM_NAMES removed - only test params that actually exist in discovered URLs

interface ParamTarget {
  baseUrl: string;
  paramName: string;
}

function extractParamTargets(urls: string[]): ParamTarget[] {
  const targets: ParamTarget[] = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      for (const [name] of parsed.searchParams) {
        const key = `${parsed.origin}${parsed.pathname}:${name}`;
        if (!seen.has(key)) {
          seen.add(key);
          targets.push({
            baseUrl: `${parsed.origin}${parsed.pathname}`,
            paramName: name,
          });
        }
      }
    } catch {
      // Skip
    }
  }
  return targets;
}

export async function checkDirectoryTraversal(
  url: string
): Promise<Finding[]> {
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

  // Collect targets from discovered URLs only - no synthetic params
  const allTargets = extractParamTargets(discoveredUrls);
  const targets = allTargets.filter((t) =>
    shouldTestParam(t.paramName, "")
  );

  const tasks = targets.flatMap((target) => {
    const key = `${target.baseUrl}:${target.paramName}`;

    return TRAVERSAL_PAYLOADS.map((payload) => async () => {
      if (reportedParams.has(key)) return;
      try {
        const testUrl = new URL(target.baseUrl);
        testUrl.searchParams.set(target.paramName, payload);
        const resp = await safeFetch(testUrl.href);
        const body = await resp.text();
        const contentType = resp.headers.get("content-type") || "";

        // For /etc/passwd or similar file content, if the response is HTML
        // it's likely a SPA shell page, not actual file content
        const isHtml = contentType.toLowerCase().includes("text/html");

        for (const indicator of SUCCESS_INDICATORS) {
          if (indicator.test(body) && !isHtml) {
            reportedParams.add(key);
            findings.push(
              makeFinding({
                severity: "CRITICAL",
                category: "Path Traversal",
                title: `Path traversal via "${target.paramName}" parameter`,
                description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to directory/path traversal. An attacker can read arbitrary files from the server filesystem.`,
                evidence: `GET ${testUrl.href} - Response contained file content indicator matching: ${indicator.source}`,
                remediation:
                  "Validate and sanitize file path inputs. Use a whitelist of allowed files or directories. Avoid passing user input directly to file system operations. Use chroot or similar containment.",
                cwe_id: "CWE-22",
              })
            );
            return;
          }
        }
      } catch {
        // Skip
      }
    });
  });

  await runWithConcurrency(tasks, 10);
  return findings;
}

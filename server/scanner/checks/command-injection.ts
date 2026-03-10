import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const COMMAND_PAYLOADS = [
  { payload: "; whoami", desc: "semicolon command chaining" },
  { payload: "| id", desc: "pipe command injection" },
  { payload: "`id`", desc: "backtick command substitution" },
  { payload: "$(whoami)", desc: "dollar-paren command substitution" },
];

// Require strong indicators - patterns that together confirm command output
// rather than single words that could appear in normal page content
const STRONG_COMMAND_INDICATORS = [
  /uid=\d+.*gid=\d+/,       // id command output (uid= AND gid= together)
  /uid=\d+.*groups=/,        // id command output variant
  /\bwww-data\b/,            // specific enough (web server user)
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

export async function checkCommandInjection(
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

  const allTargets = extractParamTargets(discoveredUrls);
  // Only test parameters that actually exist in discovered URLs
  const targets = allTargets.filter((t) =>
    shouldTestParam(t.paramName, t.originalValue)
  );

  const tasks = targets.flatMap((target) => {
    const key = `${target.baseUrl}:${target.paramName}`;

    return COMMAND_PAYLOADS.map(({ payload, desc }) => async () => {
      if (reportedParams.has(key)) return;
      try {
        const testUrl = new URL(target.baseUrl);
        testUrl.searchParams.set(
          target.paramName,
          target.originalValue + payload
        );
        const resp = await safeFetch(testUrl.href);
        const body = await resp.text();

        for (const pattern of STRONG_COMMAND_INDICATORS) {
          if (pattern.test(body)) {
            // Verify it's not a false positive by checking original response
            const origUrl = new URL(target.baseUrl);
            origUrl.searchParams.set(target.paramName, target.originalValue);
            try {
              const origResp = await safeFetch(origUrl.href);
              const origBody = await origResp.text();
              // Only report if the pattern is NOT in the original response
              if (!pattern.test(origBody)) {
                reportedParams.add(key);
                findings.push(
                  makeFinding({
                    severity: "CRITICAL",
                    category: "Command Injection",
                    title: `OS Command Injection via "${target.paramName}" parameter (${desc})`,
                    description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to OS command injection. An attacker can execute arbitrary system commands on the server.`,
                    evidence: `GET ${testUrl.href} - Response contained command output matching: ${pattern.source}`,
                    remediation:
                      "Never pass user input directly to system commands. Use language-specific APIs instead of shell commands. If shell commands are unavoidable, use strict input validation with a whitelist and proper escaping.",
                    cwe_id: "CWE-78",
                  })
                );
                return;
              }
            } catch {
              // Skip verification, don't report
            }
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

import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  extractForms,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

interface ParamTarget {
  baseUrl: string;
  paramName: string;
  originalValue: string;
}

const INPUT_TESTS = [
  {
    name: "extremely long string",
    value: "A".repeat(5000),
    checkFor: "length-overflow",
  },
  {
    name: "null byte",
    value: "test%00value",
    checkFor: "null-byte",
  },
  {
    name: "RTL override unicode",
    value: "test\u202evalue",
    checkFor: "unicode",
  },
  {
    name: "max unicode codepoint",
    value: "test\uffffvalue",
    checkFor: "unicode",
  },
  {
    name: "null unicode",
    value: "test\u0000value",
    checkFor: "unicode",
  },
  {
    name: "negative number",
    value: "-1",
    checkFor: "negative",
  },
  {
    name: "very large negative number",
    value: "-99999",
    checkFor: "negative",
  },
  {
    name: "integer overflow",
    value: "99999999999999999999",
    checkFor: "overflow",
  },
  {
    name: "empty string",
    value: "",
    checkFor: "empty",
  },
  {
    name: "special characters",
    value: "<>'\"&;|${}()[]",
    checkFor: "special-chars",
  },
  {
    name: "SQL-like input",
    value: "'; DROP TABLE--",
    checkFor: "sql-like",
  },
];

const STACK_TRACE_PATTERNS = [
  /at\s+[\w$.]+\s+\([^)]+:\d+:\d+\)/,
  /Traceback \(most recent call last\)/,
  /Exception in thread/,
  /Fatal error:.*in.*on line \d+/,
  /Stack Trace:/i,
  /System\.(\w+\.)+\w+Exception/,
  /java\.\w+\.\w+Exception/,
  /node_modules\//,
  /vendor\//,
  /\.rb:\d+:in/,
  /File ".*\.py", line \d+/,
  /goroutine \d+/,
  /panic:/,
];

const DEBUG_INFO_PATTERNS = [
  /DOCUMENT_ROOT/,
  /SERVER_SOFTWARE/,
  /DB_PASSWORD/i,
  /DATABASE_URL/i,
  /mysql_connect/,
  /pg_connect/,
  /mongodb:\/\//,
  /Internal Server Error/,
];

function extractParamTargets(urls: string[]): ParamTarget[] {
  const targets: ParamTarget[] = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      for (const [name, value] of parsed.searchParams) {
        if (!shouldTestParam(name, value)) continue;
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
  return targets.slice(0, 5);
}

export async function checkInputValidation(
  url: string
): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html = "";
  let baselineTime = 0;
  try {
    const start = performance.now();
    const resp = await safeFetch(url);
    baselineTime = performance.now() - start;
    html = await resp.text();
  } catch {
    return findings;
  }

  // Collect param targets from links
  const discoveredUrls = extractLinksWithParams(html, url);
  try {
    const parsed = new URL(url);
    if (parsed.search) discoveredUrls.push(url);
  } catch {
    // Skip
  }

  const targets = extractParamTargets(discoveredUrls);

  // Also collect targets from forms (GET forms)
  const forms = extractForms(html, url);
  for (const form of forms) {
    if (form.method !== "GET") continue;
    for (const input of form.inputs) {
      if (!input.name || !shouldTestParam(input.name, input.value)) continue;
      const key = `${form.action}:${input.name}`;
      const exists = targets.some(
        (t) => `${t.baseUrl}:${t.paramName}` === key
      );
      if (!exists && targets.length < 5) {
        targets.push({
          baseUrl: form.action,
          paramName: input.name,
          originalValue: input.value || "test",
        });
      }
    }
  }

  const reportedParams = new Set<string>();

  const tasks = targets.flatMap((target) =>
    INPUT_TESTS.map((test) => async () => {
      const key = `${test.checkFor}:${target.baseUrl}:${target.paramName}`;
      if (reportedParams.has(key)) return;

      try {
        const testUrl = new URL(target.baseUrl);
        testUrl.searchParams.set(target.paramName, test.value);

        const start = performance.now();
        const resp = await safeFetch(testUrl.href);
        const elapsed = performance.now() - start;
        const body = await resp.text();

        // Check for 500 Internal Server Error
        if (resp.status >= 500) {
          reportedParams.add(key);
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Input Validation",
              title: `Server error with ${test.name} on "${target.paramName}"`,
              description: `Sending ${test.name} (${test.checkFor}) in the "${target.paramName}" parameter at ${target.baseUrl} caused a ${resp.status} server error. This indicates the server does not properly validate or handle edge-case inputs, which may lead to denial of service or information disclosure.`,
              evidence: `GET ${testUrl.href} returned HTTP ${resp.status}. Test input: "${test.value.slice(0, 100)}${test.value.length > 100 ? "..." : ""}".`,
              remediation:
                "Implement proper input validation and sanitization for all parameters. Use allowlists where possible. Ensure error handling catches all edge cases gracefully without exposing server errors.",
              cwe_id: "CWE-20",
            })
          );

          // Check for stack trace / debug info in 500 responses
          const hasStackTrace = STACK_TRACE_PATTERNS.some((p) => p.test(body));
          const hasDebugInfo = DEBUG_INFO_PATTERNS.some((p) => p.test(body));

          if (hasStackTrace || hasDebugInfo) {
            const debugKey = `debug:${target.baseUrl}:${target.paramName}`;
            if (!reportedParams.has(debugKey)) {
              reportedParams.add(debugKey);
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "Input Validation",
                  title: `Stack trace/debug info disclosed via "${target.paramName}"`,
                  description: `The server error response for "${target.paramName}" at ${target.baseUrl} contains stack traces or debug information. This reveals internal implementation details including file paths, framework versions, and potentially database connection strings.`,
                  evidence: `GET ${testUrl.href} returned ${resp.status} with debug information in response body (${body.length} bytes). Matched patterns: ${hasStackTrace ? "stack trace" : ""}${hasStackTrace && hasDebugInfo ? ", " : ""}${hasDebugInfo ? "debug info" : ""}.`,
                  remediation:
                    "Configure custom error pages for production. Disable detailed error output (e.g., display_errors in PHP, DEBUG in Django). Log errors server-side only. Never expose stack traces to end users.",
                  cwe_id: "CWE-20",
                })
              );
            }
          }
          return;
        }

        // Check for stack trace / debug info even in non-500 responses
        const hasStackTrace = STACK_TRACE_PATTERNS.some((p) => p.test(body));
        if (hasStackTrace && resp.status !== 200) {
          const debugKey = `debug:${target.baseUrl}:${target.paramName}`;
          if (!reportedParams.has(debugKey)) {
            reportedParams.add(debugKey);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "Input Validation",
                title: `Stack trace disclosed via "${target.paramName}" (HTTP ${resp.status})`,
                description: `Sending ${test.name} in the "${target.paramName}" parameter at ${target.baseUrl} caused the server to return a stack trace in its HTTP ${resp.status} response.`,
                evidence: `GET ${testUrl.href} returned ${resp.status} with stack trace in response.`,
                remediation:
                  "Configure custom error pages for production. Disable detailed error output. Log errors server-side only.",
                cwe_id: "CWE-20",
              })
            );
          }
        }

        // Check for potential ReDoS (response time significantly longer than baseline)
        if (elapsed > 5000 && baselineTime > 0 && elapsed > baselineTime * 5) {
          const redosKey = `redos:${target.baseUrl}:${target.paramName}`;
          if (!reportedParams.has(redosKey)) {
            reportedParams.add(redosKey);
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Input Validation",
                title: `Potential ReDoS via "${target.paramName}" parameter`,
                description: `Sending ${test.name} in the "${target.paramName}" parameter at ${target.baseUrl} caused a response time of ${Math.round(elapsed)}ms compared to the baseline of ${Math.round(baselineTime)}ms (${(elapsed / baselineTime).toFixed(1)}x slower). This may indicate a Regular Expression Denial of Service (ReDoS) vulnerability.`,
                evidence: `GET ${testUrl.href} took ${Math.round(elapsed)}ms vs baseline ${Math.round(baselineTime)}ms. Input: "${test.value.slice(0, 50)}".`,
                remediation:
                  "Review server-side regular expressions for catastrophic backtracking. Use atomic groups or possessive quantifiers. Set timeouts on regex operations. Consider using RE2 or similar safe regex engines.",
                cwe_id: "CWE-20",
              })
            );
          }
        }
      } catch {
        // Skip - likely timeout or network error
      }
    })
  );

  await runWithConcurrency(tasks, 3);

  return findings;
}

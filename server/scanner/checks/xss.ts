import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const XSS_PAYLOADS = [
  { payload: "<script>alert(1)</script>", desc: "script tag injection" },
  {
    payload: '"><img src=x onerror=alert(1)>',
    desc: "event handler injection",
  },
  { payload: "javascript:alert(1)", desc: "javascript protocol" },
];

const TEMPLATE_PAYLOADS = [
  { payload: "{{7*7}}", result: "49", engine: "Jinja2/Twig/Angular" },
  { payload: "${7*7}", result: "49", engine: "Freemarker/Mako" },
  { payload: "<%= 7*7 %>", result: "49", engine: "ERB/EJS" },
  { payload: "#{7*7}", result: "49", engine: "Ruby/Pug" },
];

const DOM_XSS_SINKS = [
  { pattern: /\.innerHTML\s*=/, desc: "innerHTML assignment" },
  { pattern: /\.outerHTML\s*=/, desc: "outerHTML assignment" },
  { pattern: /document\.write\s*\(/, desc: "document.write call" },
  { pattern: /document\.writeln\s*\(/, desc: "document.writeln call" },
  { pattern: /eval\s*\(/, desc: "eval call" },
  {
    pattern: /setTimeout\s*\(\s*["'`]/,
    desc: "setTimeout with string argument",
  },
  {
    pattern: /setInterval\s*\(\s*["'`]/,
    desc: "setInterval with string argument",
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
        // Skip framework-internal and non-injectable params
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
  return targets;
}

/**
 * Check if a template expression was evaluated by comparing the injected
 * response against the original baseline response.
 *
 * Returns true only if:
 * 1. The literal template payload (e.g. `{{7*7}}`) is NOT in the response
 *    (it was actually processed, not just reflected verbatim)
 * 2. The computed result (e.g. `49`) appears in the injected response in a
 *    position where it does NOT appear in the original baseline response,
 *    meaning it was introduced by evaluating the template expression.
 */
function wasTemplateEvaluated(
  injectedBody: string,
  baselineBody: string,
  payload: string,
  result: string
): boolean {
  // If the literal payload is still in the response, it was NOT evaluated
  if (injectedBody.includes(payload)) return false;

  // If the result doesn't appear at all, nothing was evaluated
  if (!injectedBody.includes(result)) return false;

  // Find all positions of `result` in both bodies and check if the injected
  // response has occurrences that the baseline does not.
  const injectedPositions = allIndexesOf(injectedBody, result);
  const baselinePositions = new Set(allIndexesOf(baselineBody, result));

  // There must be at least one occurrence of `result` in the injected response
  // that was NOT present at the same position in the baseline response.
  for (const pos of injectedPositions) {
    if (!baselinePositions.has(pos)) {
      return true;
    }
  }

  return false;
}

function allIndexesOf(str: string, substr: string): number[] {
  const positions: number[] = [];
  let idx = str.indexOf(substr);
  while (idx !== -1) {
    positions.push(idx);
    idx = str.indexOf(substr, idx + 1);
  }
  return positions;
}

export async function checkXss(url: string): Promise<Finding[]> {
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

  // Pre-fetch baseline responses for template injection checks.
  // We need the original response (without the template payload) for comparison.
  const baselineCache = new Map<string, string>();

  const baselineTasks = targets.map((target) => async () => {
    const cacheKey = `${target.baseUrl}?${target.paramName}=${target.originalValue}`;
    if (baselineCache.has(cacheKey)) return;
    try {
      const baselineUrl = new URL(target.baseUrl);
      baselineUrl.searchParams.set(target.paramName, target.originalValue);
      const resp = await safeFetch(baselineUrl.href);
      baselineCache.set(cacheKey, await resp.text());
    } catch {
      // Skip - we'll skip the SSTI check if we can't get a baseline
    }
  });

  // Fetch baselines first
  await runWithConcurrency(baselineTasks, 10);

  // 1. Reflected XSS checks
  const reflectedTasks = targets.flatMap((target) => {
    const key = `${target.baseUrl}:${target.paramName}`;

    return XSS_PAYLOADS.map(({ payload, desc }) => async () => {
      if (reportedParams.has(key)) return;
      try {
        const testUrl = new URL(target.baseUrl);
        testUrl.searchParams.set(target.paramName, payload);
        const resp = await safeFetch(testUrl.href);
        const body = await resp.text();

        // Check if the payload is reflected unescaped
        if (body.includes(payload)) {
          reportedParams.add(key);
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Cross-Site Scripting",
              title: `Reflected XSS via "${target.paramName}" parameter (${desc})`,
              description: `The parameter "${target.paramName}" at ${target.baseUrl} reflects user input without proper encoding or sanitization. An attacker can inject arbitrary JavaScript code that executes in the victim's browser.`,
              evidence: `GET ${testUrl.href} - payload "${payload}" was reflected unescaped in the response body.`,
              remediation:
                "Encode all user input before rendering in HTML. Use context-aware output encoding (HTML entity encoding for HTML context, JavaScript encoding for JS context). Implement a strict Content-Security-Policy.",
              cwe_id: "CWE-79",
            })
          );
        }
      } catch {
        // Skip
      }
    });
  });

  // 2. Template injection checks (SSTI) - compare against baseline
  const templateTasks = targets.flatMap((target) => {
    return TEMPLATE_PAYLOADS.map(({ payload, result, engine }) => async () => {
      const key = `tpl:${target.baseUrl}:${target.paramName}`;
      if (reportedParams.has(key)) return;

      const cacheKey = `${target.baseUrl}?${target.paramName}=${target.originalValue}`;
      const baselineBody = baselineCache.get(cacheKey);
      if (baselineBody === undefined) return; // No baseline, skip

      try {
        const testUrl = new URL(target.baseUrl);
        testUrl.searchParams.set(target.paramName, payload);
        const resp = await safeFetch(testUrl.href);
        const body = await resp.text();

        if (wasTemplateEvaluated(body, baselineBody, payload, result)) {
          reportedParams.add(key);
          findings.push(
            makeFinding({
              severity: "HIGH",
              category: "Cross-Site Scripting",
              title: `Server-Side Template Injection via "${target.paramName}" parameter`,
              description: `The parameter "${target.paramName}" at ${target.baseUrl} appears to be evaluated as a template expression (${engine}). The payload ${payload} was computed to ${result}, indicating template injection.`,
              evidence: `GET ${testUrl.href} - template expression "${payload}" was evaluated to "${result}" in the response (not present in baseline response).`,
              remediation:
                "Never pass user input directly into template engines. Use sandboxed template rendering and validate all inputs.",
              cwe_id: "CWE-79",
            })
          );
        }
      } catch {
        // Skip
      }
    });
  });

  // 3. DOM XSS sink detection (static analysis of the page HTML/JS)
  const domXssTask = async () => {
    // Extract inline scripts
    const scriptRegex = /<script[^>]*>([\s\S]*?)<\/script>/gi;
    let scriptMatch: RegExpExecArray | null;
    const scriptContents: string[] = [];

    while ((scriptMatch = scriptRegex.exec(html)) !== null) {
      scriptContents.push(scriptMatch[1]);
    }

    const allJs = scriptContents.join("\n");

    for (const { pattern, desc } of DOM_XSS_SINKS) {
      if (pattern.test(allJs)) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Cross-Site Scripting",
            title: `DOM XSS sink detected: ${desc}`,
            description: `The page contains JavaScript code with a potentially dangerous DOM manipulation pattern (${desc}). If user-controlled data reaches this sink, it could lead to DOM-based Cross-Site Scripting.`,
            evidence: `Found pattern "${pattern.source}" in inline JavaScript on the page.`,
            remediation:
              "Avoid using dangerous DOM APIs like innerHTML and document.write. Use textContent or createElement instead. Sanitize any data before inserting into the DOM.",
            cwe_id: "CWE-79",
          })
        );
      }
    }
  };

  // 4. Check Content-Type encoding
  const encodingTask = async () => {
    try {
      const resp = await safeFetch(url);
      const ct = resp.headers.get("content-type") || "";
      if (
        ct.includes("text/html") &&
        !ct.toLowerCase().includes("charset")
      ) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Cross-Site Scripting",
            title: "HTML response without charset declaration",
            description:
              "The Content-Type header specifies text/html but does not include a charset parameter. In some browsers, this can enable XSS attacks through charset manipulation.",
            evidence: `Content-Type: ${ct}`,
            remediation:
              "Set the charset in the Content-Type header: Content-Type: text/html; charset=UTF-8",
            cwe_id: "CWE-79",
          })
        );
      }
    } catch {
      // Skip
    }
  };

  const allTasks = [
    ...reflectedTasks,
    ...templateTasks,
    domXssTask,
    encodingTask,
  ];

  await runWithConcurrency(
    allTasks.map((t) => (typeof t === "function" ? t : () => t)),
    10
  );

  return findings;
}

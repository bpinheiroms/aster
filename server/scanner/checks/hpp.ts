import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  extractForms,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const HPP_MARKER = "ASTER_HPP_TEST";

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
      // Skip invalid URLs
    }
  }
  return targets.slice(0, 5);
}

function detectBehavior(
  body: string,
  originalValue: string,
  marker: string
): { behavior: string; description: string } | null {
  const hasOriginal = body.includes(originalValue);
  const hasMarker = body.includes(marker);

  if (hasMarker && !hasOriginal) {
    return {
      behavior: "LAST",
      description:
        "Server uses the LAST parameter value (typical PHP behavior). A WAF checking the first value can be bypassed.",
    };
  }
  if (hasOriginal && !hasMarker) {
    return {
      behavior: "FIRST",
      description:
        "Server uses the FIRST parameter value (typical ASP.NET behavior). Validation on later values can be bypassed.",
    };
  }
  if (hasOriginal && hasMarker) {
    // Could be concatenation or array
    const concatPattern = `${originalValue},${marker}`;
    const concatPattern2 = `${originalValue}${marker}`;
    if (body.includes(concatPattern) || body.includes(concatPattern2)) {
      return {
        behavior: "CONCAT",
        description:
          "Server concatenates duplicate parameter values (typical Java/Servlet behavior). Can be abused to split payloads across parameters.",
      };
    }
    return {
      behavior: "ARRAY",
      description:
        "Server returns both values (typical Node.js/Express behavior). May cause type confusion if code expects a string.",
    };
  }
  return null;
}

export async function checkHpp(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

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
  const reportedParams = new Set<string>();

  // Test 1: Basic HPP behavior detection
  const behaviorTasks = targets.map((target) => async () => {
    const key = `${target.baseUrl}:${target.paramName}`;
    if (reportedParams.has(key)) return;

    try {
      // Send duplicate params: ?param=original&param=ASTER_HPP_TEST
      const testUrl = `${target.baseUrl}?${encodeURIComponent(target.paramName)}=${encodeURIComponent(target.originalValue)}&${encodeURIComponent(target.paramName)}=${encodeURIComponent(HPP_MARKER)}`;
      const resp = await safeFetch(testUrl);
      const body = await resp.text();

      const result = detectBehavior(body, target.originalValue, HPP_MARKER);
      if (result) {
        reportedParams.add(key);
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "HTTP Parameter Pollution",
            title: `HPP detected on "${target.paramName}" parameter (${result.behavior} behavior)`,
            description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to HTTP Parameter Pollution. ${result.description}`,
            evidence: `GET ${testUrl} — server exhibited ${result.behavior} behavior for duplicate parameters.`,
            remediation:
              "Explicitly handle duplicate parameters in your application. Use the first occurrence only and reject requests with duplicate security-sensitive parameters. Ensure WAF and application parse parameters consistently.",
            cwe_id: "CWE-235",
          })
        );
      }
    } catch {
      // Skip
    }
  });

  // Test 2: HPP WAF bypass with SQLi payload
  const wafBypassTasks = targets.map((target) => async () => {
    const key = `waf:${target.baseUrl}:${target.paramName}`;
    if (reportedParams.has(key)) return;

    try {
      const sqliPayload = "' OR '1'='1";
      const testUrl = `${target.baseUrl}?${encodeURIComponent(target.paramName)}=safe&${encodeURIComponent(target.paramName)}=${encodeURIComponent(sqliPayload)}`;
      const resp = await safeFetch(testUrl);
      const body = await resp.text();

      // If the SQLi payload appears in the response without being blocked, potential WAF bypass
      if (body.includes(sqliPayload) || body.includes("OR '1'='1")) {
        reportedParams.add(key);
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "HTTP Parameter Pollution",
            title: `HPP WAF bypass potential on "${target.paramName}" parameter`,
            description: `The parameter "${target.paramName}" at ${target.baseUrl} may allow WAF bypass via HTTP Parameter Pollution. A SQL injection payload sent as a duplicate parameter was not blocked and appeared in the response.`,
            evidence: `GET ${testUrl} — SQLi payload via duplicate parameter was reflected in response without WAF intervention.`,
            remediation:
              "Ensure WAF inspects all duplicate parameter values, not just the first. Normalize parameters before validation. Implement server-side input validation independent of WAF.",
            cwe_id: "CWE-235",
          })
        );
      }
    } catch {
      // Skip
    }
  });

  // Test 3: HPP on discovered forms
  const forms = extractForms(html, url);
  const formTasks = forms.slice(0, 3).map((form) => async () => {
    if (form.method !== "GET") return;
    const params = form.inputs.filter(
      (i) => i.name && shouldTestParam(i.name, i.value)
    );
    if (params.length === 0) return;

    const param = params[0];
    try {
      const testUrl = `${form.action}?${encodeURIComponent(param.name)}=${encodeURIComponent(param.value || "test")}&${encodeURIComponent(param.name)}=${encodeURIComponent(HPP_MARKER)}`;
      const resp = await safeFetch(testUrl);
      const body = await resp.text();

      const result = detectBehavior(body, param.value || "test", HPP_MARKER);
      if (result) {
        const key = `form:${form.action}:${param.name}`;
        if (!reportedParams.has(key)) {
          reportedParams.add(key);
          findings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "HTTP Parameter Pollution",
              title: `HPP on form parameter "${param.name}" (${result.behavior} behavior)`,
              description: `A form at ${form.action} is susceptible to HTTP Parameter Pollution on the "${param.name}" parameter. ${result.description}`,
              evidence: `GET ${testUrl} — form parameter exhibited ${result.behavior} behavior.`,
              remediation:
                "Validate and normalize all form parameters server-side. Reject requests with duplicate parameters in security-sensitive contexts.",
              cwe_id: "CWE-235",
            })
          );
        }
      }
    } catch {
      // Skip
    }
  });

  const allTasks = [...behaviorTasks, ...wafBypassTasks, ...formTasks];
  await runWithConcurrency(allTasks, 3);

  return findings;
}

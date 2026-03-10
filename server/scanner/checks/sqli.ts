import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractLinksWithParams,
  extractForms,
  runWithConcurrency,
  shouldTestParam,
} from "../utils";

const DB_INTERACTION_PATTERNS = /^(search|query|filter|id|user|email|name|q|s|keyword|term|find|lookup|select)$/i;

const SQL_ERROR_PATTERNS = [
  /mysql_fetch/i,
  /ORA-\d{5}/,
  /SQL syntax.*MySQL/i,
  /SQLSTATE\[/,
  /sqlite3[.:]/i,
  /pg_query/i,
  /ODBC\s+SQL\s+Server/i,
  /Microsoft SQL Native Client/i,
  /\[Microsoft\]\[ODBC/i,
  /Unclosed quotation mark/i,
  /quoted string not properly terminated/i,
  /syntax error at or near/i,
  /mysql_num_rows/i,
  /SQL command not properly ended/i,
  /PostgreSQL.*ERROR/i,
  /Warning.*\Wpg_/i,
  /Warning.*\Wmysqli?_/i,
  /valid MySQL result/i,
  /MySqlClient\./i,
  /com\.mysql\.jdbc/i,
  /org\.postgresql/i,
  /JDBC.*Exception/i,
];

interface ParamTarget {
  baseUrl: string;
  paramName: string;
  originalValue: string;
  fullUrl: string;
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
            fullUrl: rawUrl,
          });
        }
      }
    } catch {
      // Skip invalid URLs
    }
  }
  return targets;
}

function buildTestUrl(
  baseUrl: string,
  paramName: string,
  payload: string
): string {
  const url = new URL(baseUrl);
  url.searchParams.set(paramName, payload);
  return url.href;
}

export async function checkSqli(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedParams = new Set<string>();

  // Fetch the page and extract links
  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const discoveredUrls = extractLinksWithParams(html, url);
  // Also include the target URL itself if it has params
  try {
    const parsed = new URL(url);
    if (parsed.search) discoveredUrls.push(url);
  } catch {
    // Skip
  }

  const allTargets = extractParamTargets(discoveredUrls);
  const targets = allTargets.filter((t) =>
    shouldTestParam(t.paramName, t.originalValue)
  );
  if (targets.length === 0) return findings;

  // Test each parameter for SQL injection
  const tasks = targets.flatMap((target) => {
    const key = `${target.baseUrl}:${target.paramName}`;

    return [
      // 1. Single quote - error based
      async () => {
        if (reportedParams.has(key)) return;
        try {
          const testUrl = buildTestUrl(
            target.baseUrl,
            target.paramName,
            target.originalValue + "'"
          );
          const resp = await safeFetch(testUrl);
          const body = await resp.text();
          for (const pattern of SQL_ERROR_PATTERNS) {
            if (pattern.test(body)) {
              reportedParams.add(key);
              findings.push(
                makeFinding({
                  severity: "CRITICAL",
                  category: "SQL Injection",
                  title: `SQL Injection (error-based) in parameter "${target.paramName}"`,
                  description: `The parameter "${target.paramName}" at ${target.baseUrl} is vulnerable to SQL injection. A single quote character caused an SQL error to be returned in the response.`,
                  evidence: `GET ${testUrl} triggered SQL error pattern: ${pattern.source}`,
                  remediation:
                    "Use parameterized queries (prepared statements) instead of string concatenation. Never embed user input directly in SQL queries. Apply input validation and use an ORM where possible.",
                  cwe_id: "CWE-89",
                })
              );
              break;
            }
          }
        } catch {
          // Skip
        }
      },

      // 2. Boolean-based blind - compare response sizes
      async () => {
        if (reportedParams.has(key)) return;
        try {
          const origUrl = buildTestUrl(
            target.baseUrl,
            target.paramName,
            target.originalValue
          );
          const trueUrl = buildTestUrl(
            target.baseUrl,
            target.paramName,
            target.originalValue + "' OR '1'='1"
          );
          const [origResp, trueResp] = await Promise.all([
            safeFetch(origUrl),
            safeFetch(trueUrl),
          ]);
          const origBody = await origResp.text();
          const trueBody = await trueResp.text();

          // If injected version returns significantly more content
          // Require >2x size AND >500 bytes difference AND payload not just reflected
          const payloadReflected = trueBody.includes("' OR '1'='1");
          if (
            trueBody.length > origBody.length * 2 &&
            trueBody.length - origBody.length > 500 &&
            !payloadReflected
          ) {
            reportedParams.add(key);
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "SQL Injection",
                title: `Suspected SQL Injection (boolean-based) in parameter "${target.paramName}"`,
                description: `The parameter "${target.paramName}" at ${target.baseUrl} may be vulnerable to boolean-based blind SQL injection. The response size changed significantly with a tautology payload.`,
                evidence: `Original response: ${origBody.length} bytes, Injected response: ${trueBody.length} bytes. Payload: ' OR '1'='1`,
                remediation:
                  "Use parameterized queries (prepared statements) instead of string concatenation. Apply input validation and whitelist expected values.",
                cwe_id: "CWE-89",
              })
            );
          }
        } catch {
          // Skip
        }
      },

      // 3. UNION-based
      async () => {
        if (reportedParams.has(key)) return;
        try {
          const testUrl = buildTestUrl(
            target.baseUrl,
            target.paramName,
            "1 UNION SELECT NULL--"
          );
          const resp = await safeFetch(testUrl);
          const body = await resp.text();
          for (const pattern of SQL_ERROR_PATTERNS) {
            if (pattern.test(body)) {
              reportedParams.add(key);
              findings.push(
                makeFinding({
                  severity: "CRITICAL",
                  category: "SQL Injection",
                  title: `SQL Injection (UNION-based) in parameter "${target.paramName}"`,
                  description: `The parameter "${target.paramName}" at ${target.baseUrl} returned SQL errors when a UNION SELECT payload was injected, indicating potential SQL injection.`,
                  evidence: `GET ${testUrl} triggered SQL error pattern: ${pattern.source}`,
                  remediation:
                    "Use parameterized queries (prepared statements). Never embed user input directly in SQL queries.",
                  cwe_id: "CWE-89",
                })
              );
              break;
            }
          }
        } catch {
          // Skip
        }
      },

      // 4. Stacked queries
      async () => {
        if (reportedParams.has(key)) return;
        try {
          const testUrl = buildTestUrl(
            target.baseUrl,
            target.paramName,
            "1; DROP TABLE--"
          );
          const resp = await safeFetch(testUrl);
          const body = await resp.text();
          for (const pattern of SQL_ERROR_PATTERNS) {
            if (pattern.test(body)) {
              reportedParams.add(key);
              findings.push(
                makeFinding({
                  severity: "CRITICAL",
                  category: "SQL Injection",
                  title: `SQL Injection (stacked queries) in parameter "${target.paramName}"`,
                  description: `The parameter "${target.paramName}" at ${target.baseUrl} returned SQL errors with a stacked query payload, indicating it may be possible to execute arbitrary SQL statements.`,
                  evidence: `GET ${testUrl} triggered SQL error pattern: ${pattern.source}`,
                  remediation:
                    "Use parameterized queries (prepared statements). Disable multiple statement execution if not needed.",
                  cwe_id: "CWE-89",
                })
              );
              break;
            }
          }
        } catch {
          // Skip
        }
      },
    ];
  });

  // Also test POST forms - only those with inputs suggesting database interaction
  const forms = extractForms(html, url);
  for (const form of forms) {
    if (form.method === "POST" && form.inputs.length > 0) {
      // Only test forms that have input fields suggesting database interaction
      const hasDbInput = form.inputs.some((i) =>
        DB_INTERACTION_PATTERNS.test(i.name)
      );
      if (!hasDbInput) continue;

      tasks.push(async () => {
        const formKey = `POST:${form.action}`;
        if (reportedParams.has(formKey)) return;
        try {
          const params = new URLSearchParams();
          for (const input of form.inputs) {
            params.set(input.name, input.value || "test");
          }
          // Test first text input with a quote
          const textInput = form.inputs.find(
            (i) => i.type === "text" || i.type === "textarea" || i.type === "search"
          );
          if (textInput) {
            params.set(textInput.name, "' OR '1'='1");
          }
          const resp = await safeFetch(form.action, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: params.toString(),
          });
          const body = await resp.text();
          for (const pattern of SQL_ERROR_PATTERNS) {
            if (pattern.test(body)) {
              reportedParams.add(formKey);
              findings.push(
                makeFinding({
                  severity: "CRITICAL",
                  category: "SQL Injection",
                  title: `SQL Injection in POST form at ${form.action}`,
                  description: `A form submitting to ${form.action} returned SQL errors when injection payloads were submitted, indicating SQL injection vulnerability.`,
                  evidence: `POST ${form.action} with injected form data triggered SQL error pattern: ${pattern.source}`,
                  remediation:
                    "Use parameterized queries for all database operations. Validate and sanitize all form inputs server-side.",
                  cwe_id: "CWE-89",
                })
              );
              break;
            }
          }
        } catch {
          // Skip
        }
      });
    }
  }

  await runWithConcurrency(tasks, 10);
  return findings;
}

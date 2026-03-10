import type { Finding } from "../types";
import { makeFinding, safeFetch, runWithConcurrency } from "../utils";

const STACK_TRACE_PATTERNS = [
  /at\s+[\w.]+\s+\([\w/\\:.-]+:\d+:\d+\)/,  // Node.js stack trace
  /Traceback \(most recent call last\)/i,       // Python
  /Exception in thread/i,                        // Java
  /Fatal error:.*on line \d+/i,                  // PHP
  /System\.(\w+\.)+\w+Exception/,                // .NET
  /goroutine \d+ \[/,                            // Go
  /panic:/,                                       // Go/Rust panic
  /#\d+\s+[\w\\/:.-]+\(\d+\)/,                  // PHP stack trace
];

const FRAMEWORK_PATTERNS = [
  { pattern: /Laravel/i, name: "Laravel" },
  { pattern: /Django/i, name: "Django" },
  { pattern: /Flask/i, name: "Flask" },
  { pattern: /Express/i, name: "Express" },
  { pattern: /Rails/i, name: "Ruby on Rails" },
  { pattern: /Spring\s+Framework/i, name: "Spring" },
  { pattern: /ASP\.NET/i, name: "ASP.NET" },
  { pattern: /Symfony/i, name: "Symfony" },
  { pattern: /Next\.js/i, name: "Next.js" },
  { pattern: /Nuxt/i, name: "Nuxt.js" },
  { pattern: /CakePHP/i, name: "CakePHP" },
  { pattern: /Yii/i, name: "Yii Framework" },
];

const INTERNAL_PATH_PATTERNS = [
  /\/home\/[\w.-]+\//,
  /\/var\/www\//,
  /\/usr\/local\//,
  /\/opt\//,
  /\/srv\//,
  /C:\\[\w\\]+\\/,
  /\/app\/[\w.-]+\//,
  /\/root\//,
  /node_modules\//,
];

const DB_CONNECTION_PATTERNS = [
  /mysql:\/\/[\w:@]+/i,
  /postgres(ql)?:\/\/[\w:@]+/i,
  /mongodb(\+srv)?:\/\/[\w:@]+/i,
  /redis:\/\/[\w:@]+/i,
  /DSN=[\w;=]+/i,
  /Server=[\w.]+;Database=/i,
  /Data Source=[\w.]+;/i,
];

const DEBUG_INDICATORS = [
  /DEBUG\s*[=:]\s*True/i,
  /FLASK_DEBUG/i,
  /app\.debug\s*=\s*true/i,
  /Whoops!/i,
  /Xdebug/i,
  /debugbar/i,
  /Django Debug Toolbar/i,
  /X-Debug-Token/i,
];

interface ErrorTest {
  name: string;
  makeRequest: (baseUrl: string) => Promise<{ status: number; body: string; headers: Headers } | null>;
}

const ERROR_TESTS: ErrorTest[] = [
  {
    name: "Long URL",
    makeRequest: async (baseUrl) => {
      try {
        const longPath = "/a".repeat(2048);
        const resp = await safeFetch(`${baseUrl}${longPath}`);
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "Invalid method PROPFIND",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(baseUrl, { method: "PROPFIND" });
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "Invalid Content-Type",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(baseUrl, {
          method: "POST",
          headers: { "Content-Type": "application/x-invalid-type-12345" },
          body: "test",
        });
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "Path with special chars (~)",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(`${baseUrl}/~admin`);
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "Path traversal (..;)",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(`${baseUrl}/..;/`);
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "Path with semicolon",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(`${baseUrl}/;`);
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
  {
    name: "404 error page",
    makeRequest: async (baseUrl) => {
      try {
        const resp = await safeFetch(`${baseUrl}/this-page-definitely-does-not-exist-12345`);
        return { status: resp.status, body: await resp.text(), headers: resp.headers };
      } catch { return null; }
    },
  },
];

function analyzeErrorResponse(
  testName: string,
  body: string,
  headers: Headers,
  findings: Finding[]
) {
  // Stack traces
  for (const pattern of STACK_TRACE_PATTERNS) {
    if (pattern.test(body)) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Error Handling",
          title: `Stack trace exposed in '${testName}' error response`,
          description:
            "A stack trace was found in the error response. Stack traces reveal internal code structure, file paths, and library versions, aiding attackers in crafting targeted exploits.",
          evidence: `Test: ${testName}\nPattern matched: ${pattern.source}`,
          remediation:
            "Configure production error handlers to return generic error messages. Never expose stack traces to end users.",
          cwe_id: "CWE-209",
        })
      );
      break;
    }
  }

  // Framework/version exposure
  for (const { pattern, name } of FRAMEWORK_PATTERNS) {
    if (pattern.test(body)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Error Handling",
          title: `Framework '${name}' exposed in '${testName}' error response`,
          description: `The error response reveals the application framework (${name}), helping attackers identify known vulnerabilities for that framework.`,
          evidence: `Test: ${testName}\nFramework detected: ${name}`,
          remediation: "Customize error pages to remove framework-specific error templates.",
          cwe_id: "CWE-200",
        })
      );
      break;
    }
  }

  // Internal paths
  for (const pattern of INTERNAL_PATH_PATTERNS) {
    if (pattern.test(body)) {
      const match = body.match(pattern);
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Error Handling",
          title: `Internal file path exposed in '${testName}' error response`,
          description:
            "Internal server file paths are visible in the error response. This reveals the server's directory structure and can help attackers locate sensitive files.",
          evidence: `Test: ${testName}\nPath: ${match?.[0] ?? "matched"}`,
          remediation: "Suppress detailed error information in production. Use generic error pages.",
          cwe_id: "CWE-200",
        })
      );
      break;
    }
  }

  // Database connection strings
  for (const pattern of DB_CONNECTION_PATTERNS) {
    if (pattern.test(body)) {
      findings.push(
        makeFinding({
          severity: "CRITICAL",
          category: "Error Handling",
          title: `Database connection string exposed in '${testName}' error response`,
          description:
            "A database connection string was found in the error response. This may expose database credentials, host addresses, and database names.",
          evidence: `Test: ${testName}\nPattern matched: ${pattern.source} (details redacted for safety)`,
          remediation:
            "Immediately remove database connection details from error responses. Rotate exposed credentials. Use environment variables for configuration.",
          cwe_id: "CWE-200",
        })
      );
      break;
    }
  }

  // Debug mode indicators
  for (const pattern of DEBUG_INDICATORS) {
    if (pattern.test(body)) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Error Handling",
          title: `Debug mode indicator found in '${testName}' response`,
          description:
            "The application appears to be running in debug mode, which typically exposes detailed error information, internal state, and may provide interactive debugging capabilities.",
          evidence: `Test: ${testName}\nIndicator: ${pattern.source}`,
          remediation: "Disable debug mode in production. Set DEBUG=False/false in configuration.",
          cwe_id: "CWE-489",
        })
      );
      break;
    }
  }

  // X-Debug-Token header
  if (headers.get("x-debug-token") || headers.get("x-debug-token-link")) {
    findings.push(
      makeFinding({
        severity: "HIGH",
        category: "Error Handling",
        title: "Debug profiler token exposed in response headers",
        description:
          "The X-Debug-Token header indicates a debug profiler (e.g., Symfony Web Profiler) is enabled in production, potentially exposing detailed application internals.",
        evidence: `X-Debug-Token: ${headers.get("x-debug-token") ?? "N/A"}`,
        remediation: "Disable the debug profiler in production environments.",
        cwe_id: "CWE-489",
      })
    );
  }
}

export async function checkErrorHandling(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  const tasks = ERROR_TESTS.map((test) => async () => {
    const result = await test.makeRequest(url);
    if (result) {
      return { testName: test.name, ...result };
    }
    return null;
  });

  const results = await runWithConcurrency(tasks, 5);

  const seenTitles = new Set<string>();
  for (const r of results) {
    if (r.status === "fulfilled" && r.value) {
      const { testName, body, headers } = r.value;
      const before = findings.length;
      analyzeErrorResponse(testName, body, headers, findings);
      // Deduplicate findings
      for (let i = findings.length - 1; i >= before; i--) {
        if (seenTitles.has(findings[i].title)) {
          findings.splice(i, 1);
        } else {
          seenTitles.add(findings[i].title);
        }
      }
    }
  }

  return findings;
}

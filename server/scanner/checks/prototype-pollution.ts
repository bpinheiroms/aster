import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

const POLLUTION_PAYLOADS = [
  "__proto__[polluted]=true",
  "constructor[prototype][polluted]=true",
  "__proto__.polluted=true",
];

const VULNERABLE_PATTERNS = [
  { pattern: /Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?!{)/g, name: "Object.assign({}, userInput)" },
  { pattern: /\_\.merge\s*\(/g, name: "_.merge()" },
  { pattern: /\$\.extend\s*\(\s*true\s*,/g, name: "$.extend(true," },
  { pattern: /deepmerge\s*\(/g, name: "deepmerge()" },
  { pattern: /lodash\.merge/g, name: "lodash.merge" },
  { pattern: /Object\.assign\s*\(\s*target/gi, name: "Object.assign(target, ...)" },
];

const JQUERY_VERSION_REGEX = /jquery[\/.-](\d+)\.(\d+)\.(\d+)/i;
const JQUERY_COMMENT_REGEX = /jQuery\s+v(\d+)\.(\d+)\.(\d+)/;

export async function checkPrototypePollution(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  // Fetch the page
  let html: string;
  let baseResp: Response;
  try {
    baseResp = await safeFetch(url);
    html = await baseResp.text();
  } catch {
    return findings;
  }

  // Test URL parameter payloads
  const payloadResults = await Promise.allSettled(
    POLLUTION_PAYLOADS.map(async (payload) => {
      try {
        const separator = url.includes("?") ? "&" : "?";
        const testUrl = `${url}${separator}${payload}`;
        const resp = await safeFetch(testUrl);
        const testHtml = await resp.text();
        return { payload, status: resp.status, differs: testHtml !== html, length: testHtml.length };
      } catch {
        return null;
      }
    })
  );

  for (const result of payloadResults) {
    if (result.status === "fulfilled" && result.value) {
      const { payload, differs, length } = result.value;
      // If the response differs significantly, it might indicate pollution
      const baseLength = html.length;
      const sizeDiff = Math.abs(length - baseLength);
      if (differs && sizeDiff > 50) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Prototype Pollution",
            title: "Potential prototype pollution via URL parameters",
            description: `The server response changed significantly when prototype pollution payload was added to the URL. This may indicate that user input is being merged into objects unsafely.`,
            evidence: `Payload: ?${payload} | Response size difference: ${sizeDiff} bytes`,
            remediation:
              "Sanitize user input before merging into objects. Use Object.create(null) for lookup objects. Freeze Object.prototype.",
            cwe_id: "CWE-1321",
          })
        );
        break; // One finding is enough for URL params
      }
    }
  }

  // Check for vulnerable code patterns in HTML/inline JS
  for (const { pattern, name } of VULNERABLE_PATTERNS) {
    pattern.lastIndex = 0; // Reset regex state
    if (pattern.test(html)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Prototype Pollution",
          title: `Potentially vulnerable pattern found: ${name}`,
          description: `The page contains JavaScript code using '${name}', which is a known vector for prototype pollution if user-controlled input reaches it.`,
          evidence: `Pattern '${name}' detected in page source`,
          remediation:
            "Validate and sanitize all user input before passing to object merge/extend functions. Consider using safer alternatives.",
          cwe_id: "CWE-1321",
        })
      );
    }
  }

  // Check for vulnerable jQuery versions (< 3.4.0 for $.extend prototype pollution CVE-2019-11358)
  const versionMatches = [
    html.match(JQUERY_VERSION_REGEX),
    html.match(JQUERY_COMMENT_REGEX),
  ].filter(Boolean);

  for (const match of versionMatches) {
    if (!match) continue;
    const major = parseInt(match[1], 10);
    const minor = parseInt(match[2], 10);
    const patch = parseInt(match[3], 10);

    if (major < 3 || (major === 3 && minor < 4) || (major === 3 && minor === 4 && patch === 0)) {
      findings.push(
        makeFinding({
          severity: "HIGH",
          category: "Prototype Pollution",
          title: `jQuery ${major}.${minor}.${patch} vulnerable to prototype pollution (CVE-2019-11358)`,
          description: `jQuery versions before 3.4.0 are vulnerable to prototype pollution via $.extend(true, ...). This can lead to property injection and potentially XSS or denial of service.`,
          evidence: `jQuery version ${major}.${minor}.${patch} detected`,
          remediation: "Upgrade jQuery to version 3.4.0 or later.",
          cwe_id: "CWE-1321",
        })
      );
      break;
    }
  }

  return findings;
}

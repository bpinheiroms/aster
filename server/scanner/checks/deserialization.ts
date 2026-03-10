import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractForms,
  runWithConcurrency,
} from "../utils";

// Serialized data detection patterns
const JAVA_SERIAL_BASE64 = /rO0AB[A-Za-z0-9+/=]/;
const JAVA_SERIAL_HEX = /aced0005/i;
const PHP_SERIAL_OBJECT = /O:\d+:"[^"]+"/;
const PHP_SERIAL_ARRAY = /a:\d+:\{/;
const PHP_SERIAL_STRING = /s:\d+:"[^"]*"/;
const DOTNET_VIEWSTATE = /__VIEWSTATE/i;
const DOTNET_VIEWSTATE_GENERATOR = /__VIEWSTATEGENERATOR/i;
const DOTNET_EVENT_VALIDATION = /__EVENTVALIDATION/i;
const PYTHON_PICKLE_BASE64 = /gASV[A-Za-z0-9+/=]/;

// Framework detection patterns in headers/content
const JAVA_FACES_PATTERN = /javax\.faces/i;
const DOTNET_PATTERN = /X-AspNet-Version|X-Powered-By:\s*ASP\.NET/i;

interface SerializationFinding {
  type: string;
  location: string;
  value: string;
  detail: string;
}

function checkValueForSerialization(
  value: string,
  location: string
): SerializationFinding | null {
  if (!value || value.length < 4) return null;

  // Java serialized data
  if (JAVA_SERIAL_BASE64.test(value)) {
    return {
      type: "Java",
      location,
      value: value.substring(0, 80),
      detail: "Base64-encoded Java serialized object (rO0AB prefix)",
    };
  }
  if (JAVA_SERIAL_HEX.test(value)) {
    return {
      type: "Java",
      location,
      value: value.substring(0, 80),
      detail: "Hex-encoded Java serialized object (aced0005 magic bytes)",
    };
  }

  // PHP serialized data
  if (PHP_SERIAL_OBJECT.test(value)) {
    return {
      type: "PHP",
      location,
      value: value.substring(0, 80),
      detail: "PHP serialized object (O:N:\"ClassName\" pattern)",
    };
  }
  if (PHP_SERIAL_ARRAY.test(value) && PHP_SERIAL_STRING.test(value)) {
    return {
      type: "PHP",
      location,
      value: value.substring(0, 80),
      detail: "PHP serialized array/string data",
    };
  }

  // Python pickle
  if (PYTHON_PICKLE_BASE64.test(value)) {
    return {
      type: "Python",
      location,
      value: value.substring(0, 80),
      detail: "Base64-encoded Python pickle (gASV prefix)",
    };
  }

  // Try base64 decode to check for binary signatures
  try {
    const decoded = atob(value.substring(0, 20));
    if (decoded.startsWith("\x80")) {
      return {
        type: "Python",
        location,
        value: value.substring(0, 80),
        detail: "Base64-encoded data with Python pickle magic byte (0x80)",
      };
    }
  } catch {
    // Not valid base64
  }

  return null;
}

function parseCookies(cookieHeader: string): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!cookieHeader) return cookies;

  const parts = cookieHeader.split(/;\s*/);
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx > 0) {
      const name = part.substring(0, eqIdx).trim();
      const value = part.substring(eqIdx + 1).trim();
      cookies.set(name, value);
    }
  }
  return cookies;
}

export async function checkDeserialization(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const reportedLocations = new Set<string>();

  // Fetch the page
  let html = "";
  let responseHeaders: Headers;
  try {
    const resp = await safeFetch(url);
    responseHeaders = resp.headers;
    html = await resp.text();
  } catch {
    return findings;
  }

  const serialFindings: SerializationFinding[] = [];

  // Check response headers for serialization frameworks
  const allHeaders = Array.from(responseHeaders.entries());
  for (const [name, value] of allHeaders) {
    const headerStr = `${name}: ${value}`;
    if (JAVA_FACES_PATTERN.test(headerStr)) {
      serialFindings.push({
        type: "Java",
        location: `Response header: ${name}`,
        value: value.substring(0, 80),
        detail: "JavaServer Faces detected - may use Java serialization for view state",
      });
    }
    if (DOTNET_PATTERN.test(headerStr)) {
      serialFindings.push({
        type: ".NET",
        location: `Response header: ${name}`,
        value: value.substring(0, 80),
        detail: "ASP.NET detected - check for ViewState deserialization",
      });
    }
  }

  // Check cookies for serialized data
  const setCookieHeader = responseHeaders.get("set-cookie");
  if (setCookieHeader) {
    const cookies = parseCookies(setCookieHeader);
    for (const [cookieName, cookieValue] of cookies) {
      const decoded = decodeURIComponent(cookieValue);
      const finding = checkValueForSerialization(decoded, `Cookie: ${cookieName}`);
      if (finding) {
        serialFindings.push(finding);
      }
    }
  }

  // Check for .NET ViewState
  const hasViewState = DOTNET_VIEWSTATE.test(html);
  const hasViewStateGenerator = DOTNET_VIEWSTATE_GENERATOR.test(html);
  const hasEventValidation = DOTNET_EVENT_VALIDATION.test(html);

  if (hasViewState) {
    // Extract ViewState value
    const vsMatch = html.match(
      /name="__VIEWSTATE"[^>]*value="([^"]*)"/i
    ) || html.match(
      /value="([^"]*)"[^>]*name="__VIEWSTATE"/i
    );
    const vsValue = vsMatch ? vsMatch[1] : "";

    if (!hasViewStateGenerator && !hasEventValidation) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Deserialization",
          title: "ASP.NET ViewState without MAC validation",
          description: `The page at ${url} contains a __VIEWSTATE hidden field but lacks __VIEWSTATEGENERATOR and __EVENTVALIDATION fields. This suggests ViewState MAC validation may be disabled, making the ViewState vulnerable to deserialization attacks.`,
          evidence: `Found __VIEWSTATE (${vsValue.length} chars) without __VIEWSTATEGENERATOR or __EVENTVALIDATION. ViewState prefix: ${vsValue.substring(0, 40)}...`,
          remediation:
            "Enable ViewState MAC validation (enableViewStateMac=true in web.config). Use ViewState encryption. Upgrade to ASP.NET 4.5+ where MAC validation is enforced by default. Consider using alternatives to ViewState for state management.",
          cwe_id: "CWE-502",
        })
      );
      reportedLocations.add("viewstate");
    } else {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Deserialization",
          title: "ASP.NET ViewState detected (MAC validation present)",
          description: `The page at ${url} uses ASP.NET ViewState with apparent MAC validation (__VIEWSTATEGENERATOR and/or __EVENTVALIDATION present). While currently protected, ensure MAC keys are strong and ViewState encryption is enabled.`,
          evidence: `Found __VIEWSTATE with ${hasViewStateGenerator ? "__VIEWSTATEGENERATOR" : ""} ${hasEventValidation ? "__EVENTVALIDATION" : ""} fields present.`,
          remediation:
            "Ensure ViewState encryption is enabled in addition to MAC validation. Use strong, unique machine keys. Monitor for ViewState padding oracle attacks.",
          cwe_id: "CWE-502",
        })
      );
      reportedLocations.add("viewstate");
    }
  }

  // Check hidden form fields for serialized data
  const forms = extractForms(html, url);
  for (const form of forms) {
    for (const input of form.inputs) {
      if (input.type === "hidden" && input.value) {
        const decoded = decodeURIComponent(input.value);
        const finding = checkValueForSerialization(
          decoded,
          `Hidden field: ${input.name} in form at ${form.action}`
        );
        if (finding) {
          serialFindings.push(finding);
        }
      }
    }
  }

  // Check page content for additional serialization indicators
  // Look for base64 strings in JavaScript that might be serialized data
  const base64Matches = html.match(
    /["']([A-Za-z0-9+/]{40,}={0,2})["']/g
  );
  if (base64Matches) {
    for (const match of base64Matches.slice(0, 20)) {
      const value = match.slice(1, -1); // Remove quotes
      const finding = checkValueForSerialization(value, "Embedded base64 in page content");
      if (finding) {
        serialFindings.push(finding);
      }
    }
  }

  // Generate findings for each serialization detection
  for (const sf of serialFindings) {
    const locKey = `${sf.type}:${sf.location}`;
    if (reportedLocations.has(locKey)) continue;
    reportedLocations.add(locKey);

    const severity = sf.type === "Java" || sf.type === "Python" ? "HIGH" : "HIGH";

    findings.push(
      makeFinding({
        severity,
        category: "Deserialization",
        title: `${sf.type} serialized data detected in ${sf.location}`,
        description: `${sf.type} serialized data was detected at ${url} in ${sf.location}. ${sf.detail}. If this data is deserialized without validation, it could be exploited for remote code execution or data tampering.`,
        evidence: `Location: ${sf.location}. Value prefix: ${sf.value}`,
        remediation:
          sf.type === "Java"
            ? "Avoid Java native deserialization of untrusted data. Use JSON or XML instead. If deserialization is required, use an allowlist of permitted classes (e.g., ObjectInputFilter in Java 9+). Monitor for common gadget chain libraries (Commons Collections, Spring, etc.)."
            : sf.type === "PHP"
            ? "Avoid unserialize() on user-controlled data. Use json_decode() instead. If deserialization is needed, validate data integrity with HMAC before deserializing."
            : sf.type === "Python"
            ? "Never use pickle.loads() on untrusted data. Use JSON or other safe serialization formats. If pickle is required, restrict the classes that can be unpickled."
            : "Avoid deserializing untrusted data. Use safe serialization formats (JSON). Validate data integrity before deserialization.",
        cwe_id: "CWE-502",
      })
    );
  }

  // Test for PHP deserialization if PHP serialized data was found in cookies/params
  const phpFindings = serialFindings.filter((sf) => sf.type === "PHP");
  if (phpFindings.length > 0) {
    const tasks: (() => Promise<void>)[] = [];

    for (const phpFinding of phpFindings) {
      if (phpFinding.location.startsWith("Cookie:")) {
        tasks.push(async () => {
          try {
            // Send a modified serialized payload to trigger errors
            const modifiedPayload = 'O:9:"BadObject":0:{}';
            const cookieName = phpFinding.location.replace("Cookie: ", "");
            const resp = await safeFetch(url, {
              headers: {
                Cookie: `${cookieName}=${encodeURIComponent(modifiedPayload)}`,
              },
            });
            const body = await resp.text();

            // Check for deserialization errors
            if (
              /unserialize/i.test(body) ||
              /Class.*not found/i.test(body) ||
              /PHP Fatal error/i.test(body) ||
              /Allowed memory size/i.test(body)
            ) {
              findings.push(
                makeFinding({
                  severity: "CRITICAL",
                  category: "Deserialization",
                  title: `PHP deserialization confirmed via cookie "${cookieName}"`,
                  description: `The cookie "${cookieName}" at ${url} is deserialized by the server. Sending a modified PHP serialized object triggered a deserialization error. An attacker can craft malicious PHP objects to achieve remote code execution using known gadget chains.`,
                  evidence: `Modified cookie value triggered PHP deserialization error in response.`,
                  remediation:
                    "Do not use PHP unserialize() on user-controlled data. Switch to json_decode(). If deserialization is required, implement integrity validation (HMAC) and use allowed_classes parameter.",
                  cwe_id: "CWE-502",
                })
              );
            }
          } catch {
            // Skip
          }
        });
      }
    }

    await runWithConcurrency(tasks, 5);
  }

  return findings;
}

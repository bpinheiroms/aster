import type { Finding } from "../types";
import { makeFinding, safeFetch, extractForms } from "../utils";

const CSRF_TOKEN_NAMES = [
  "csrf",
  "csrf_token",
  "csrfmiddlewaretoken",
  "_csrf",
  "_token",
  "token",
  "authenticity_token",
  "xsrf",
  "_xsrf",
  "anti-csrf-token",
  "__requestverificationtoken",
  "antiforgery",
];

export async function checkFormAnalysis(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const forms = extractForms(html, url);
  if (forms.length === 0) return findings;

  const parsedUrl = new URL(url);
  const isHttps = parsedUrl.protocol === "https:";

  for (const form of forms) {
    // 1. Check for CSRF tokens
    const hasCsrfToken = form.inputs.some((input) => {
      if (input.type !== "hidden") return false;
      const lowerName = input.name.toLowerCase();
      return CSRF_TOKEN_NAMES.some(
        (tokenName) =>
          lowerName === tokenName ||
          lowerName.includes("csrf") ||
          lowerName.includes("xsrf") ||
          lowerName.includes("token")
      );
    });

    if (
      form.method === "POST" &&
      !hasCsrfToken &&
      form.inputs.length > 0
    ) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Form Security",
          title: `Form without CSRF protection: ${form.action}`,
          description: `A POST form submitting to ${form.action} does not contain a CSRF token. This may allow Cross-Site Request Forgery attacks where an attacker tricks a user into submitting unintended requests.`,
          evidence: `Form action="${form.action}" method="POST" - no hidden input with CSRF token name found. Form fields: ${form.inputs.map((i) => i.name).join(", ")}`,
          remediation:
            "Include a unique, unpredictable CSRF token in every state-changing form. Validate the token server-side on form submission. Use the SameSite cookie attribute as an additional defense.",
          cwe_id: "CWE-352",
        })
      );
    }

    // 2. Check for login forms over HTTP
    const hasPasswordField = form.inputs.some(
      (input) => input.type === "password"
    );
    if (hasPasswordField) {
      // Check if form action is HTTP
      let formActionInsecure = false;
      try {
        const actionUrl = new URL(form.action);
        formActionInsecure = actionUrl.protocol === "http:";
      } catch {
        formActionInsecure = !isHttps;
      }

      if (!isHttps || formActionInsecure) {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "Form Security",
            title: "Login form served or submitted over HTTP",
            description:
              "A form with a password field is served over HTTP or submits to an HTTP URL. Credentials can be intercepted by network attackers (man-in-the-middle).",
            evidence: `Form with password field at ${form.action} - page served over ${parsedUrl.protocol} and form action uses ${formActionInsecure ? "HTTP" : "HTTPS"}.`,
            remediation:
              "Serve all pages with login forms over HTTPS. Ensure form actions also use HTTPS. Implement HSTS to prevent downgrade attacks.",
            cwe_id: "CWE-522",
          })
        );
      }

      // 3. Check password field autocomplete
      const passwordInputs = form.inputs.filter(
        (input) => input.type === "password"
      );
      for (const pwInput of passwordInputs) {
        const autocompleteMatch = form.html.match(
          new RegExp(
            `<input[^>]*name=["']${pwInput.name}["'][^>]*autocomplete=["']([^"']*)["']`,
            "i"
          )
        );
        const autocompleteValue = autocompleteMatch
          ? autocompleteMatch[1]
          : null;

        if (!autocompleteValue || autocompleteValue.toLowerCase() !== "off") {
          findings.push(
            makeFinding({
              severity: "LOW",
              category: "Form Security",
              title: `Password field "${pwInput.name}" allows autocomplete`,
              description: `The password field "${pwInput.name}" does not have autocomplete="off". Browsers may store the password, which could be retrieved by other users of the same device or by malware.`,
              evidence: `Input name="${pwInput.name}" type="password" - autocomplete is ${autocompleteValue ? `"${autocompleteValue}"` : "not set"}.`,
              remediation:
                'Add autocomplete="off" to password input fields, or use autocomplete="new-password" for registration forms.',
              cwe_id: "CWE-522",
            })
          );
        }
      }
    }

    // 4. Check for forms posting to external domains
    try {
      const formActionUrl = new URL(form.action);
      if (
        formActionUrl.hostname !== parsedUrl.hostname &&
        form.method === "POST"
      ) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Form Security",
            title: `Form posts data to external domain: ${formActionUrl.hostname}`,
            description: `A form on ${parsedUrl.hostname} submits data to ${formActionUrl.hostname}. This could be legitimate (e.g., payment processor) or indicate data exfiltration.`,
            evidence: `Form action="${form.action}" posts to external domain ${formActionUrl.hostname}. Fields: ${form.inputs.map((i) => i.name).join(", ")}`,
            remediation:
              "Verify that external form submissions are intentional and go to trusted third-party services. Consider proxying through your own server for sensitive data.",
            cwe_id: "CWE-352",
          })
        );
      }
    } catch {
      // Invalid URL, skip
    }

    // 5. Check for file upload forms
    const hasFileInput = form.inputs.some((input) => input.type === "file");
    if (hasFileInput) {
      // Check if enctype is set properly
      const enctypeMatch = form.html.match(
        /enctype=["']([^"']*)["']/i
      );
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Form Security",
          title: `File upload form found at ${form.action}`,
          description: `A file upload form was found. If the server does not properly validate uploaded files (type, size, content), it may be vulnerable to unrestricted file upload attacks.`,
          evidence: `Form action="${form.action}" contains file input. Enctype: ${enctypeMatch ? enctypeMatch[1] : "not set"}.`,
          remediation:
            "Validate file type, size, and content on the server side. Store uploads outside the web root. Use a whitelist of allowed file extensions. Scan uploads for malware.",
          cwe_id: "CWE-352",
        })
      );
    }
  }

  return findings;
}

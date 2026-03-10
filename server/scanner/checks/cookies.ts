import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

interface ParsedCookie {
  name: string;
  value: string;
  attributes: Record<string, string | true>;
  raw: string;
}

function parseCookies(headers: Headers): ParsedCookie[] {
  const cookies: ParsedCookie[] = [];
  // headers.getSetCookie() returns all Set-Cookie headers
  const setCookieHeaders = headers.getSetCookie?.() ?? [];

  for (const raw of setCookieHeaders) {
    const parts = raw.split(";").map((s) => s.trim());
    const [nameValue, ...rest] = parts;
    const eqIndex = nameValue.indexOf("=");
    if (eqIndex === -1) continue;

    const name = nameValue.substring(0, eqIndex).trim();
    const value = nameValue.substring(eqIndex + 1).trim();
    const attributes: Record<string, string | true> = {};

    for (const attr of rest) {
      const aEq = attr.indexOf("=");
      if (aEq === -1) {
        attributes[attr.toLowerCase()] = true;
      } else {
        attributes[attr.substring(0, aEq).trim().toLowerCase()] =
          attr.substring(aEq + 1).trim();
      }
    }

    cookies.push({ name, value, attributes, raw });
  }

  return cookies;
}

const SESSION_COOKIE_PATTERNS = [
  /sess/i, /session/i, /sid/i, /token/i, /auth/i, /jwt/i, /login/i, /csrf/i, /xsrf/i,
  /connect\.sid/i, /phpsessid/i, /jsessionid/i, /asp\.net_sessionid/i,
];

function isSessionCookie(name: string): boolean {
  return SESSION_COOKIE_PATTERNS.some((p) => p.test(name));
}

export async function checkCookies(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  const resp = await safeFetch(url);
  const cookies = parseCookies(resp.headers);

  if (cookies.length === 0) {
    return findings;
  }

  for (const cookie of cookies) {
    const isSession = isSessionCookie(cookie.name);
    const label = isSession ? "session cookie" : "cookie";

    // Missing HttpOnly
    if (!("httponly" in cookie.attributes)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Cookie Security",
          title: `${cookie.name}: Missing HttpOnly flag`,
          description: `The ${label} "${cookie.name}" does not have the HttpOnly flag, making it accessible to JavaScript and vulnerable to XSS-based theft.`,
          evidence: `Set-Cookie: ${cookie.raw}`,
          remediation: `Add the HttpOnly flag to the "${cookie.name}" cookie.`,
          cwe_id: "CWE-1004",
        })
      );
    }

    // Missing Secure
    if (!("secure" in cookie.attributes)) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Cookie Security",
          title: `${cookie.name}: Missing Secure flag`,
          description: `The ${label} "${cookie.name}" does not have the Secure flag, allowing it to be sent over unencrypted HTTP connections.`,
          evidence: `Set-Cookie: ${cookie.raw}`,
          remediation: `Add the Secure flag to the "${cookie.name}" cookie.`,
          cwe_id: "CWE-614",
        })
      );
    }

    // Missing SameSite
    if (!("samesite" in cookie.attributes)) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "Cookie Security",
          title: `${cookie.name}: Missing SameSite attribute`,
          description: `The ${label} "${cookie.name}" does not have a SameSite attribute, which may allow cross-site request forgery.`,
          evidence: `Set-Cookie: ${cookie.raw}`,
          remediation: `Add SameSite=Strict or SameSite=Lax to the "${cookie.name}" cookie.`,
          cwe_id: "CWE-1275",
        })
      );
    }

    // Overly broad domain
    const domain = cookie.attributes["domain"];
    if (typeof domain === "string") {
      const parts = domain.replace(/^\./, "").split(".");
      if (parts.length <= 2 && domain.startsWith(".")) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "Cookie Security",
            title: `${cookie.name}: Overly broad Domain attribute`,
            description: `The cookie "${cookie.name}" has a broad domain scope (${domain}), making it accessible to all subdomains.`,
            evidence: `Set-Cookie: ${cookie.raw}`,
            remediation: `Restrict the Domain attribute to the specific subdomain that needs the cookie.`,
            cwe_id: "CWE-1275",
          })
        );
      }
    }

    // Session cookie without expiry
    if (
      isSession &&
      !("expires" in cookie.attributes) &&
      !("max-age" in cookie.attributes)
    ) {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "Cookie Security",
          title: `${cookie.name}: Session cookie without explicit expiry`,
          description: `The session cookie "${cookie.name}" has no Expires or Max-Age attribute. It will persist as a session cookie (deleted when browser closes), which is generally acceptable but worth noting.`,
          evidence: `Set-Cookie: ${cookie.raw}`,
          remediation: `Consider setting an appropriate Max-Age for session cookies to limit their lifetime.`,
          cwe_id: "CWE-613",
        })
      );
    }
  }

  return findings;
}

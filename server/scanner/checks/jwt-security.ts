import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
} from "../utils";

const JWT_REGEX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/g;

const COMMON_WEAK_SECRETS = ["secret", "password", "123456", "key"];

const SENSITIVE_PAYLOAD_FIELDS = [
  "password", "secret", "ssn", "credit_card", "creditcard",
  "cc_number", "card_number", "cvv", "pin",
];

function base64UrlDecode(str: string): string {
  try {
    // Replace URL-safe characters
    const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
    // Add padding
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    return atob(padded);
  } catch {
    return "";
  }
}

function decodeJwtPart(part: string): Record<string, any> | null {
  try {
    const decoded = base64UrlDecode(part);
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

async function hmacSha256(secret: string, message: string): Promise<string> {
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const signature = await crypto.subtle.sign("HMAC", key, enc.encode(message));
    // Convert to base64url
    const base64 = btoa(String.fromCharCode(...new Uint8Array(signature)));
    return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  } catch {
    return "";
  }
}

function extractJwtsFromText(text: string): string[] {
  const tokens = new Set<string>();
  let match: RegExpExecArray | null;
  const regex = new RegExp(JWT_REGEX.source, "g");
  while ((match = regex.exec(text)) !== null) {
    tokens.add(match[0]);
  }
  return Array.from(tokens);
}

export async function checkJwtSecurity(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const analyzedTokens = new Set<string>();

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

  const jwts: string[] = [];

  // Check response headers for JWTs
  const headerNames = ["authorization", "set-cookie"];
  for (const headerName of headerNames) {
    const headerValue = responseHeaders.get(headerName);
    if (headerValue) {
      jwts.push(...extractJwtsFromText(headerValue));
    }
  }

  // Check all Set-Cookie headers (may have multiple)
  const rawHeaders = responseHeaders as any;
  if (rawHeaders.getSetCookie) {
    try {
      const cookies: string[] = rawHeaders.getSetCookie();
      for (const cookie of cookies) {
        jwts.push(...extractJwtsFromText(cookie));
      }
    } catch {
      // Fallback: already checked set-cookie above
    }
  }

  // Check HTML/JS content for JWTs
  jwts.push(...extractJwtsFromText(html));

  if (jwts.length === 0) return findings;

  // Analyze each unique JWT
  for (const token of jwts) {
    // Use first 50 chars as key to avoid dupes
    const tokenKey = token.substring(0, 50);
    if (analyzedTokens.has(tokenKey)) continue;
    analyzedTokens.add(tokenKey);

    const parts = token.split(".");
    if (parts.length < 2) continue;

    const header = decodeJwtPart(parts[0]);
    const payload = decodeJwtPart(parts[1]);

    if (!header || !payload) continue;

    const truncatedToken = token.length > 80
      ? token.substring(0, 40) + "..." + token.substring(token.length - 20)
      : token;

    // Check 1: Algorithm "none"
    if (
      header.alg &&
      String(header.alg).toLowerCase() === "none"
    ) {
      findings.push(
        makeFinding({
          severity: "CRITICAL",
          category: "JWT Security",
          title: 'JWT uses "alg: none" - signature bypass',
          description: `A JWT found at ${url} uses the "none" algorithm, meaning its signature is not verified. An attacker can modify the token payload freely.`,
          evidence: `Token header: alg=${header.alg}. Token: ${truncatedToken}`,
          remediation:
            "Never accept JWTs with 'alg: none'. Explicitly validate the algorithm against a whitelist of expected algorithms on the server side.",
          cwe_id: "CWE-347",
        })
      );
    }

    // Check 2: HS256 with RSA key (algorithm confusion potential)
    if (header.alg === "HS256") {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "JWT Security",
          title: "JWT uses HS256 - potential algorithm confusion attack",
          description: `A JWT at ${url} uses HS256 (HMAC-SHA256). If the server also has RSA public keys, an attacker might exploit an algorithm confusion vulnerability by signing a modified token with the public key as the HMAC secret.`,
          evidence: `Token header: alg=${header.alg}. Token: ${truncatedToken}`,
          remediation:
            "Explicitly specify and validate the expected algorithm on the server side. Never use a shared verification function for both symmetric (HS256) and asymmetric (RS256) algorithms.",
          cwe_id: "CWE-347",
        })
      );
    }

    // Check 3: Missing exp claim
    if (payload.exp === undefined) {
      findings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "JWT Security",
          title: "JWT has no expiration (missing exp claim)",
          description: `A JWT at ${url} does not contain an "exp" (expiration) claim. This token never expires, meaning if compromised, it can be used indefinitely.`,
          evidence: `Token payload has no "exp" field. Token: ${truncatedToken}`,
          remediation:
            "Always include an expiration claim (exp) in JWTs. Set a reasonable expiration time based on the use case (e.g., 15 minutes for access tokens, 7 days for refresh tokens).",
          cwe_id: "CWE-347",
        })
      );
    }

    // Check 4: exp too far in future (>1 year)
    if (payload.exp !== undefined) {
      const now = Math.floor(Date.now() / 1000);
      const oneYear = 365 * 24 * 60 * 60;
      if (payload.exp - now > oneYear) {
        findings.push(
          makeFinding({
            severity: "LOW",
            category: "JWT Security",
            title: "JWT has very long expiration (>1 year)",
            description: `A JWT at ${url} has an expiration more than one year in the future. Long-lived tokens increase the window of opportunity for misuse if compromised.`,
            evidence: `Token exp: ${payload.exp} (${new Date(payload.exp * 1000).toISOString()}). Token: ${truncatedToken}`,
            remediation:
              "Reduce JWT expiration to a shorter duration. Use refresh tokens for long-lived sessions rather than long-lived access tokens.",
            cwe_id: "CWE-347",
          })
        );
      }
    }

    // Check 5: Sensitive data in payload
    for (const field of SENSITIVE_PAYLOAD_FIELDS) {
      const lowerPayload = JSON.stringify(payload).toLowerCase();
      if (lowerPayload.includes(`"${field}"`)) {
        findings.push(
          makeFinding({
            severity: "HIGH",
            category: "JWT Security",
            title: `JWT contains sensitive field "${field}" in payload`,
            description: `A JWT at ${url} contains a "${field}" field in its payload. JWTs are only base64-encoded (not encrypted) and can be read by anyone. Sensitive data should never be stored in JWT payloads.`,
            evidence: `Token payload contains field matching "${field}". Token: ${truncatedToken}`,
            remediation:
              "Never store sensitive data (passwords, secrets, SSNs, credit card numbers) in JWT payloads. JWTs are not encrypted by default. Use JWE (JSON Web Encryption) if sensitive data must be included, or store sensitive data server-side.",
            cwe_id: "CWE-347",
          })
        );
        break; // One finding per token for sensitive data
      }
    }

    // Check 6: Weak kid header (injectable)
    if (header.kid !== undefined) {
      const kid = String(header.kid);
      if (
        kid.includes("/") ||
        kid.includes("..") ||
        kid.includes("'") ||
        kid.includes(";")
      ) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "JWT Security",
            title: "JWT kid header contains suspicious characters",
            description: `A JWT at ${url} has a "kid" (Key ID) header with characters that suggest it might be vulnerable to injection (path traversal, SQL injection). The kid value is: "${kid}".`,
            evidence: `Token kid header: ${kid}. Token: ${truncatedToken}`,
            remediation:
              "Validate the kid header against a strict allowlist. Never use the kid value directly in file paths or database queries.",
            cwe_id: "CWE-347",
          })
        );
      } else {
        findings.push(
          makeFinding({
            severity: "INFO",
            category: "JWT Security",
            title: "JWT uses kid header",
            description: `A JWT at ${url} uses a "kid" (Key ID) header (value: "${kid}"). The kid header can be a vector for injection attacks if not properly validated server-side.`,
            evidence: `Token kid header: ${kid}. Token: ${truncatedToken}`,
            remediation:
              "Ensure the kid header is validated against a strict allowlist of known key identifiers.",
            cwe_id: "CWE-347",
          })
        );
      }
    }

    // Check 7: jku or x5u headers pointing to external URLs
    for (const headerKey of ["jku", "x5u"]) {
      if (header[headerKey]) {
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "JWT Security",
            title: `JWT uses ${headerKey} header pointing to external URL`,
            description: `A JWT at ${url} contains a "${headerKey}" header (${header[headerKey]}). This header points to an external URL for key retrieval. If the server blindly trusts this URL, an attacker can provide their own signing keys.`,
            evidence: `Token ${headerKey}: ${header[headerKey]}. Token: ${truncatedToken}`,
            remediation:
              `Do not trust the ${headerKey} header from the token. Use a hardcoded or preconfigured JWKS endpoint. If dynamic key resolution is needed, validate the URL against a strict allowlist.`,
            cwe_id: "CWE-347",
          })
        );
      }
    }

    // Check 8: Try to verify with common weak secrets (HS256 only)
    if (header.alg === "HS256" && parts.length === 3) {
      const signingInput = `${parts[0]}.${parts[1]}`;
      const existingSignature = parts[2];

      for (const weakSecret of COMMON_WEAK_SECRETS) {
        try {
          const computedSig = await hmacSha256(weakSecret, signingInput);
          if (computedSig && computedSig === existingSignature) {
            findings.push(
              makeFinding({
                severity: "CRITICAL",
                category: "JWT Security",
                title: `JWT signed with weak secret: "${weakSecret}"`,
                description: `A JWT at ${url} is signed with the weak secret "${weakSecret}". An attacker can forge valid tokens by signing arbitrary payloads with this known secret, allowing complete authentication bypass.`,
                evidence: `Token verified with HMAC-SHA256 using secret "${weakSecret}". Token: ${truncatedToken}`,
                remediation:
                  "Use a strong, randomly generated secret (at least 256 bits of entropy) for HMAC-based JWT signing. Rotate secrets regularly. Consider using asymmetric algorithms (RS256, ES256) instead.",
                cwe_id: "CWE-347",
              })
            );
            break; // Found weak secret, no need to try others
          }
        } catch {
          // Skip crypto errors
        }
      }
    }
  }

  return findings;
}

import type { Finding, CheckFunction } from "./types";
import { checkHeaders } from "./checks/headers";
import { checkCors } from "./checks/cors";
import { checkTls } from "./checks/tls";
import { checkInfoDisclosure } from "./checks/info-disclosure";
import { checkCookies } from "./checks/cookies";
import { checkTechFingerprint } from "./checks/tech-fingerprint";
import { checkRateLimit } from "./checks/rate-limit";
import { checkMethods } from "./checks/methods";
import { checkSubresource } from "./checks/subresource";
import { checkOpenRedirect } from "./checks/open-redirect";
import { checkDns } from "./checks/dns";
import { checkApiDiscovery } from "./checks/api-discovery";
import { checkSqli } from "./checks/sqli";
import { checkXss } from "./checks/xss";
import { checkDirectoryTraversal } from "./checks/directory-traversal";
import { checkCommandInjection } from "./checks/command-injection";
import { checkHostHeader } from "./checks/host-header";
import { checkCrlfInjection } from "./checks/crlf-injection";
import { checkSensitiveFiles } from "./checks/sensitive-files";
import { checkClickjacking } from "./checks/clickjacking";
import { checkFormAnalysis } from "./checks/form-analysis";
import { checkVersionVulns } from "./checks/version-vulns";
import { checkModernFrameworks } from "./checks/nextjs-vulns";
import { checkApiSecurity } from "./checks/api-security";
import { checkJsAnalysis } from "./checks/js-analysis";
import { checkSubdomainEnum } from "./checks/subdomain-enum";
import { checkSslCert } from "./checks/ssl-cert";
import { checkCspAnalysis } from "./checks/csp-analysis";
import { checkPrototypePollution } from "./checks/prototype-pollution";
import { checkNosqlInjection } from "./checks/nosql-injection";
import { checkWafDetection } from "./checks/waf-detection";
import { checkCachePoisoning } from "./checks/cache-poisoning";
import { checkRequestSmuggling } from "./checks/request-smuggling";
import { checkThirdPartyScripts } from "./checks/third-party-scripts";
import { checkEmailSecurity } from "./checks/email-security";
import { checkErrorHandling } from "./checks/error-handling";
import { checkWebsocket } from "./checks/websocket";
import { checkPrivacy } from "./checks/privacy";
import { checkHpp } from "./checks/hpp";
import { checkRaceCondition } from "./checks/race-condition";
import { checkMassAssignment } from "./checks/mass-assignment";
import { checkSubdomainTakeover } from "./checks/subdomain-takeover";
import { checkGraphqlSecurity } from "./checks/graphql-security";
import { checkInputValidation } from "./checks/input-validation";
import { checkSsrf } from "./checks/ssrf";
import { checkXxe } from "./checks/xxe";
import { checkJwtSecurity } from "./checks/jwt-security";
import { checkAuthBypass } from "./checks/auth-bypass";
import { checkFileUpload } from "./checks/file-upload";
import { checkDeserialization } from "./checks/deserialization";
import { checkIdor } from "./checks/idor";

export interface CheckDefinition {
  name: string;
  fn: CheckFunction;
  category: string;
}

export const CHECK_CATEGORIES = [
  "INJECTION",
  "AUTH & ACCESS",
  "DATA & SECRETS",
  "CONFIGURATION",
  "INFRASTRUCTURE",
  "APPLICATION",
  "ADVANCED",
] as const;

export const ALL_CHECKS: CheckDefinition[] = [
  // INJECTION
  { name: "SQL Injection", fn: checkSqli, category: "INJECTION" },
  { name: "Cross-Site Scripting", fn: checkXss, category: "INJECTION" },
  { name: "Command Injection", fn: checkCommandInjection, category: "INJECTION" },
  { name: "CRLF Injection", fn: checkCrlfInjection, category: "INJECTION" },
  { name: "NoSQL Injection", fn: checkNosqlInjection, category: "INJECTION" },
  { name: "XXE", fn: checkXxe, category: "INJECTION" },
  { name: "SSRF", fn: checkSsrf, category: "INJECTION" },
  { name: "Host Header Injection", fn: checkHostHeader, category: "INJECTION" },

  // AUTH & ACCESS
  { name: "Auth Bypass", fn: checkAuthBypass, category: "AUTH & ACCESS" },
  { name: "IDOR", fn: checkIdor, category: "AUTH & ACCESS" },
  { name: "CORS Configuration", fn: checkCors, category: "AUTH & ACCESS" },
  { name: "JWT Security", fn: checkJwtSecurity, category: "AUTH & ACCESS" },
  { name: "Clickjacking", fn: checkClickjacking, category: "AUTH & ACCESS" },
  { name: "Form Security Analysis", fn: checkFormAnalysis, category: "AUTH & ACCESS" },

  // DATA & SECRETS
  { name: "Information Disclosure", fn: checkInfoDisclosure, category: "DATA & SECRETS" },
  { name: "Sensitive File Discovery", fn: checkSensitiveFiles, category: "DATA & SECRETS" },
  { name: "JavaScript Analysis", fn: checkJsAnalysis, category: "DATA & SECRETS" },
  { name: "Cookie Security", fn: checkCookies, category: "DATA & SECRETS" },
  { name: "Privacy & Compliance", fn: checkPrivacy, category: "DATA & SECRETS" },

  // CONFIGURATION
  { name: "Security Headers", fn: checkHeaders, category: "CONFIGURATION" },
  { name: "TLS/SSL", fn: checkTls, category: "CONFIGURATION" },
  { name: "CSP Deep Analysis", fn: checkCspAnalysis, category: "CONFIGURATION" },
  { name: "DNS Security", fn: checkDns, category: "CONFIGURATION" },
  { name: "Email Security", fn: checkEmailSecurity, category: "CONFIGURATION" },
  { name: "Error Handling", fn: checkErrorHandling, category: "CONFIGURATION" },
  { name: "HTTP Methods", fn: checkMethods, category: "CONFIGURATION" },

  // INFRASTRUCTURE
  { name: "WAF Detection", fn: checkWafDetection, category: "INFRASTRUCTURE" },
  { name: "Rate Limiting", fn: checkRateLimit, category: "INFRASTRUCTURE" },
  { name: "Cache Poisoning", fn: checkCachePoisoning, category: "INFRASTRUCTURE" },
  { name: "Request Smuggling", fn: checkRequestSmuggling, category: "INFRASTRUCTURE" },
  { name: "Subdomain Enumeration", fn: checkSubdomainEnum, category: "INFRASTRUCTURE" },
  { name: "Subdomain Takeover", fn: checkSubdomainTakeover, category: "INFRASTRUCTURE" },
  { name: "SSL Certificate Analysis", fn: checkSslCert, category: "INFRASTRUCTURE" },

  // APPLICATION
  { name: "Technology Fingerprint", fn: checkTechFingerprint, category: "APPLICATION" },
  { name: "Modern Framework Security", fn: checkModernFrameworks, category: "APPLICATION" },
  { name: "API Discovery", fn: checkApiDiscovery, category: "APPLICATION" },
  { name: "API Security", fn: checkApiSecurity, category: "APPLICATION" },
  { name: "GraphQL Security", fn: checkGraphqlSecurity, category: "APPLICATION" },
  { name: "WebSocket Security", fn: checkWebsocket, category: "APPLICATION" },
  { name: "Third-Party Scripts", fn: checkThirdPartyScripts, category: "APPLICATION" },
  { name: "Known Vulnerabilities", fn: checkVersionVulns, category: "APPLICATION" },
  { name: "Subresource Integrity", fn: checkSubresource, category: "APPLICATION" },

  // ADVANCED
  { name: "Prototype Pollution", fn: checkPrototypePollution, category: "ADVANCED" },
  { name: "HTTP Parameter Pollution", fn: checkHpp, category: "ADVANCED" },
  { name: "Race Condition", fn: checkRaceCondition, category: "ADVANCED" },
  { name: "Mass Assignment", fn: checkMassAssignment, category: "ADVANCED" },
  { name: "File Upload", fn: checkFileUpload, category: "ADVANCED" },
  { name: "Deserialization", fn: checkDeserialization, category: "ADVANCED" },
  { name: "Input Validation", fn: checkInputValidation, category: "ADVANCED" },
  { name: "Directory Traversal", fn: checkDirectoryTraversal, category: "ADVANCED" },
  { name: "Open Redirect", fn: checkOpenRedirect, category: "ADVANCED" },
];

export function computeSummary(findings: Finding[]) {
  return {
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
    info: findings.filter((f) => f.severity === "INFO").length,
    total: findings.length,
  };
}

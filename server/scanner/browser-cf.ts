/**
 * Browser-based authenticated scanning with @cloudflare/puppeteer.
 *
 * Cloudflare Workers-compatible version. Uses:
 * - Puppeteer via Browser Rendering API (env.BROWSER)
 * - R2 for screenshots (env.SCREENSHOTS)
 * - ScanRepo (D1) for persistence
 * - AI analyzer for real-time vulnerability analysis
 */
import puppeteer from "@cloudflare/puppeteer";
import type { Env } from "../env";
import type { ScanRepo } from "../db/scan-repository";
import type { Finding, ScanEvent } from "./types";
import { makeFinding } from "./utils";
import { analyzePageWithAi, getAiNavigationSuggestion, type AiAction } from "./ai-analyzer";
import { computeSummary } from "./checks-registry";
import {
  type Page,
  type Browser,
  locator,
  type LocatorLike,
  waitForTimeout,
  waitForNetworkIdle,
  getCookies,
  addInitScript,
  findVisible,
  clickByTextMatch,
  clickByExactText,
  clearAndType,
  getAttr,
} from "./puppeteer-compat";

// ─── Types ───────────────────────────────────────────────────────────────────

export interface BrowserScanOptions {
  url: string;
  credentials?: {
    email: string;
    password: string;
  };
  maxPages?: number;
}

interface PageData {
  url: string;
  title: string;
  html: string;
  cookies: Array<{ name: string; value: string; httpOnly?: boolean; secure?: boolean; sameSite?: string }>;
  localStorage: Record<string, string>;
  networkRequests: Array<{ url: string; method: string; status: number; headers: Record<string, string> }>;
  forms: Array<{ action: string; method: string; inputs: string[] }>;
  links: string[];
  consoleLogs: string[];
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

async function emitEvent(
  repo: ScanRepo,
  scanId: string,
  type: ScanEvent["type"],
  message: string,
  data?: Record<string, any>,
) {
  await repo.addEvent(scanId, {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    type,
    message,
    data,
  });
}

async function takeScreenshot(
  page: Page,
  scanId: string,
  name: string,
  r2: R2Bucket,
  repo: ScanRepo,
): Promise<string> {
  try {
    const buffer = await page.screenshot({ fullPage: false });
    const key = `${scanId}/${name}.png`;
    await r2.put(key, buffer);
    await repo.saveScreenshot(scanId, name, key);
  } catch {
    // Screenshot failures shouldn't break the scan
  }
  return name;
}

async function extractPageData(page: Page): Promise<PageData> {
  const url = page.url();
  const title = await page.title();
  const html = await page.content();

  const rawCookies = await getCookies(page);
  const cookies = rawCookies.map((c: any) => ({
    name: c.name,
    value: (c.value || "").slice(0, 50),
    httpOnly: c.httpOnly,
    secure: c.secure,
    sameSite: c.sameSite,
  }));

  const localStorage = await page.evaluate(() => {
    const items: Record<string, string> = {};
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key) items[key] = (window.localStorage.getItem(key) || "").slice(0, 200);
    }
    return items;
  });

  const forms = await page.evaluate(() => {
    return Array.from(document.querySelectorAll("form")).map((form) => ({
      action: form.action || window.location.href,
      method: (form.method || "GET").toUpperCase(),
      inputs: Array.from(form.querySelectorAll("input, textarea, select")).map(
        (el) => `${el.getAttribute("type") || "text"}:${el.getAttribute("name") || "unnamed"}`,
      ),
    }));
  });

  const links = await page.evaluate(() => {
    const origin = window.location.origin;
    return Array.from(
      new Set(
        Array.from(document.querySelectorAll("a[href]"))
          .map((a) => {
            try {
              const u = new URL(a.getAttribute("href") || "", window.location.href);
              return u.origin === origin ? u.href : null;
            } catch {
              return null;
            }
          })
          .filter((u): u is string => u !== null),
      ),
    );
  });

  return {
    url,
    title,
    html,
    cookies,
    localStorage,
    networkRequests: [],
    forms,
    links,
    consoleLogs: [],
  };
}

async function findInput(page: Page, selectors: string[]): Promise<LocatorLike | null> {
  return findVisible(page, selectors, 1500);
}

// ─── Login Flow ──────────────────────────────────────────────────────────────

async function attemptLogin(
  page: Page,
  scanId: string,
  repo: ScanRepo,
  r2: R2Bucket,
  credentials: { email: string; password: string },
): Promise<boolean> {
  await emitEvent(repo, scanId, "info", "Attempting login...");
  await takeScreenshot(page, scanId, "01-before-login", r2, repo);

  const emailSelectors = [
    'input[type="email"]',
    'input[name="email"]',
    'input[name="username"]',
    'input[name="user"]',
    'input[name="login"]',
    'input[id="email"]',
    'input[id="username"]',
    'input[autocomplete="email"]',
    'input[autocomplete="username"]',
    'input[placeholder*="email" i]',
    'input[placeholder*="user" i]',
    'input[placeholder*="e-mail" i]',
    'input[type="text"][name*="mail" i]',
    'input[type="text"][name*="user" i]',
  ];

  const passwordSelectors = [
    'input[type="password"]',
    'input[name="password"]',
    'input[name="pass"]',
    'input[id="password"]',
    'input[autocomplete="current-password"]',
  ];

  let emailInput = await findInput(page, emailSelectors);
  let passwordInput = await findInput(page, passwordSelectors);

  // If no form fields, try "continue with email" toggle buttons
  if (!emailInput || !passwordInput) {
    const clicked = await clickByTextMatch(
      page,
      "(email|e-mail|continue with email|use email|email instead)",
      "button, a, [data-testid]",
    );
    if (clicked) {
      await emitEvent(repo, scanId, "info", "Found email toggle button, clicked");
      await waitForTimeout(2000);
      emailInput = await findInput(page, emailSelectors);
      passwordInput = await findInput(page, passwordSelectors);
      if (emailInput || passwordInput) {
        await emitEvent(repo, scanId, "info", "Email/password fields appeared after clicking toggle");
      }
    }
  }

  // If no form found, look for login link/button
  if (!emailInput || !passwordInput) {
    await emitEvent(repo, scanId, "info", "No login form found, looking for login link/button...");

    // Try CSS selectors first
    const loginLinkSelectors = [
      'a[href*="login"]',
      'a[href*="signin"]',
      'a[href*="sign-in"]',
      'a[href*="entrar"]',
      'a[href*="auth"]',
      'a[href*="account"]',
      '[data-testid*="login" i]',
      '[data-testid*="signin" i]',
    ];

    let foundLoginLink = false;
    for (const sel of loginLinkSelectors) {
      const loc = locator(page, sel);
      if (await loc.isVisible({ timeout: 1000 })) {
        await emitEvent(repo, scanId, "info", `Found login trigger: ${sel}`);
        await loc.click();
        foundLoginLink = true;
        break;
      }
    }

    // Try text-based selectors
    if (!foundLoginLink) {
      foundLoginLink = await clickByTextMatch(
        page,
        "(log\\s*in|sign\\s*in|entrar|login|enter)",
        "button, a",
      );
    }

    if (foundLoginLink) {
      await Promise.race([
        waitForNetworkIdle(page, 8000),
        waitForTimeout(3000),
      ]);
      await waitForTimeout(1500);
      await emitEvent(repo, scanId, "info", `Now at: ${page.url()}`);
      await takeScreenshot(page, scanId, "02-login-page", r2, repo);

      emailInput = await findInput(page, emailSelectors);
      passwordInput = await findInput(page, passwordSelectors);

      // Try email toggle on the login page too
      if (!emailInput && !passwordInput) {
        const toggled = await clickByTextMatch(
          page,
          "(email|e-mail|continue with email|use email|email instead)",
          "button, a",
        );
        if (toggled) {
          await waitForTimeout(2000);
          await takeScreenshot(page, scanId, "02b-after-email-toggle", r2, repo);
          emailInput = await findInput(page, emailSelectors);
          passwordInput = await findInput(page, passwordSelectors);
        }
      }
    }
  }

  // Handle multi-step login (email first, then password)
  if (emailInput && !passwordInput) {
    await emitEvent(repo, scanId, "info", "Found email field only - may be multi-step login");
    await emailInput.fill(credentials.email);
    await takeScreenshot(page, scanId, "02b-email-step", r2, repo);

    const nextBtn = await findVisible(page, [
      'button[type="submit"]',
      'input[type="submit"]',
      "form button",
    ]);
    if (nextBtn) {
      await nextBtn.click();
    } else {
      await emailInput.press("Enter");
    }

    await waitForTimeout(2000);
    await waitForNetworkIdle(page, 8000);
    passwordInput = await findInput(page, passwordSelectors);
    if (passwordInput) {
      await emitEvent(repo, scanId, "info", "Password field appeared on step 2");
    }
  }

  if (!emailInput && !passwordInput) {
    await emitEvent(repo, scanId, "error", "Could not find any login form fields");
    await takeScreenshot(page, scanId, "02-no-login-form", r2, repo);
    return false;
  }

  // Fill credentials
  if (emailInput && passwordInput) {
    await emailInput.fill(credentials.email);
    await passwordInput.fill(credentials.password);
  } else if (passwordInput) {
    await passwordInput.fill(credentials.password);
  }

  await emitEvent(repo, scanId, "info", `Filled credentials for ${credentials.email}`);
  await takeScreenshot(page, scanId, "03-credentials-filled", r2, repo);

  // Find and click submit button
  const submitSelectors = [
    'button[type="submit"]',
    'input[type="submit"]',
    'form button:not([type="button"])',
    "form button",
  ];

  let submitted = false;
  for (const sel of submitSelectors) {
    const loc = locator(page, sel);
    if (await loc.isVisible({ timeout: 1000 })) {
      await loc.click();
      submitted = true;
      await emitEvent(repo, scanId, "info", `Clicked submit: ${sel}`);
      break;
    }
  }

  // Try text-based submit
  if (!submitted) {
    submitted = await clickByTextMatch(
      page,
      "(log\\s*in|sign\\s*in|entrar|submit|continue|enter|acessar)",
      "button, input[type='submit']",
    );
  }

  if (!submitted && passwordInput) {
    await passwordInput.press("Enter");
    await emitEvent(repo, scanId, "info", "Pressed Enter to submit");
  }

  await emitEvent(repo, scanId, "info", "Login submitted, waiting for response...");

  // Wait for navigation/SPA route change
  await Promise.race([
    waitForNetworkIdle(page, 15000),
    waitForTimeout(5000),
  ]);
  await waitForTimeout(3000);

  await takeScreenshot(page, scanId, "04-after-login", r2, repo);

  // Check login success
  const currentUrl = page.url();
  const cookies = await getCookies(page);

  const hasAuthCookie = cookies.some(
    (c: any) =>
      c.name.toLowerCase().includes("session") ||
      c.name.toLowerCase().includes("token") ||
      c.name.toLowerCase().includes("auth") ||
      c.name.toLowerCase().includes("jwt") ||
      c.name.toLowerCase().includes("sid") ||
      c.name.toLowerCase().includes("connect.sid"),
  );

  const hasLocalStorageToken = await page.evaluate(() => {
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i)?.toLowerCase() || "";
      if (key.includes("token") || key.includes("auth") || key.includes("session") || key.includes("user"))
        return true;
    }
    return false;
  });

  const urlChangedFromLogin =
    !currentUrl.includes("login") && !currentUrl.includes("signin") && !currentUrl.includes("sign-in");

  const hasErrorMsg = await page.evaluate(() => {
    const errorTexts = ["invalid", "incorrect", "wrong", "failed", "error", "inválido", "incorreto"];
    const alerts = document.querySelectorAll('[role="alert"], .error, .alert-danger, .text-red, .text-danger');
    for (const el of alerts) {
      const text = el.textContent?.toLowerCase() || "";
      if (errorTexts.some((t) => text.includes(t))) return true;
    }
    return false;
  });

  const signals = { hasAuthCookie, hasLocalStorageToken, urlChangedFromLogin, hasErrorMsg };
  await emitEvent(repo, scanId, "info", `Login signals: ${JSON.stringify(signals)}`);

  const loginSuccess = !hasErrorMsg && (hasAuthCookie || hasLocalStorageToken || urlChangedFromLogin);

  if (loginSuccess) {
    await emitEvent(repo, scanId, "info", `Login successful! Now at: ${currentUrl}`);
    await emitEvent(
      repo,
      scanId,
      "info",
      `Cookies: ${cookies.map((c: any) => `${c.name}(httpOnly=${c.httpOnly},secure=${c.secure})`).join(", ")}`,
    );
  } else {
    await emitEvent(
      repo,
      scanId,
      "error",
      `Login may have failed. URL: ${currentUrl}, error on page: ${hasErrorMsg}`,
    );
  }

  return loginSuccess;
}

// ─── AI Action Execution ─────────────────────────────────────────────────────

async function executeAiAction(
  page: Page,
  action: AiAction,
  currentUrl: string,
  scanId: string,
  repo: ScanRepo,
): Promise<Omit<Finding, "id"> | null> {
  const originalUrl = page.url();

  switch (action.type) {
    case "xss_test": {
      const payloads = [
        action.payload || '<img src=x onerror=alert(1)>',
        '"><script>alert(1)</script>',
        "javascript:alert(1)",
      ];
      try {
        const el = await page.$(action.target).catch(() => null);
        if (el) {
          for (const payload of payloads) {
            await clearAndType(page, el, "");
            await clearAndType(page, el, payload);
            const html = await page.content();
            if (html.includes(payload) && !html.includes(encodeURIComponent(payload))) {
              await emitEvent(repo, scanId, "info", `XSS test: payload reflected unescaped in ${action.target}`);
              return {
                severity: "HIGH",
                category: "XSS",
                title: `Reflected XSS in ${action.target}`,
                description: `Input field ${action.target} reflects user input without proper sanitization. The payload "${payload}" was found unescaped in the page HTML.`,
                evidence: `Payload: ${payload}\nTarget: ${action.target}\nPage: ${currentUrl}`,
                remediation:
                  "Sanitize all user input before rendering. Use Content-Security-Policy headers. Encode HTML entities in output.",
                cwe_id: "CWE-79",
              };
            }
          }
          await emitEvent(repo, scanId, "info", `XSS test on ${action.target}: payloads escaped correctly`);
        } else {
          const url = new URL(currentUrl);
          url.searchParams.set("q", payloads[0]);
          await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
          const html = await page.content();
          if (html.includes(payloads[0])) {
            return {
              severity: "HIGH",
              category: "XSS",
              title: "Reflected XSS via URL parameter",
              description: "URL parameter injection reflects payload unescaped in page output.",
              evidence: `URL: ${url.toString()}\nPayload found in HTML`,
              remediation: "Sanitize all query parameters before rendering. Implement CSP headers.",
              cwe_id: "CWE-79",
            };
          }
          await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
        }
      } catch {
        /* test failed, not a vuln */
      }
      return null;
    }

    case "sqli_test": {
      const payloads = [action.payload || "' OR '1'='1", "1; DROP TABLE users--", "' UNION SELECT NULL--"];
      try {
        const el = await page.$(action.target).catch(() => null);
        if (el) {
          for (const payload of payloads) {
            await clearAndType(page, el, "");
            await clearAndType(page, el, payload);
            await page.keyboard.press("Enter");
            await waitForTimeout(2000);
            const html = (await page.content()).toLowerCase();
            const sqlErrors = [
              "sql syntax",
              "mysql",
              "postgresql",
              "sqlite",
              "ora-",
              "unclosed quotation",
              "unterminated string",
              "syntax error",
            ];
            if (sqlErrors.some((e) => html.includes(e))) {
              await emitEvent(
                repo,
                scanId,
                "info",
                `SQLi test: SQL error detected with payload on ${action.target}`,
              );
              return {
                severity: "CRITICAL",
                category: "SQL Injection",
                title: `SQL Injection in ${action.target}`,
                description: `Input field ${action.target} is vulnerable to SQL injection. Database error messages were returned when injecting SQL payloads.`,
                evidence: `Payload: ${payload}\nTarget: ${action.target}\nSQL error found in response`,
                remediation:
                  "Use parameterized queries/prepared statements. Never concatenate user input into SQL queries. Implement input validation.",
                cwe_id: "CWE-89",
              };
            }
            await page.goBack().catch(() => {});
            await waitForTimeout(500);
          }
          await emitEvent(repo, scanId, "info", `SQLi test on ${action.target}: no SQL errors detected`);
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "csrf_test": {
      try {
        const forms = await page.$$("form");
        for (const form of forms) {
          const csrfInput = await form
            .$('input[name*="csrf"], input[name*="token"], input[name*="_token"], input[name*="authenticity"]')
            .catch(() => null);
          const actionAttr = (await getAttr(form, "action")) || "";
          const method = ((await getAttr(form, "method")) || "get").toUpperCase();
          if (method === "POST" && !csrfInput) {
            await emitEvent(repo, scanId, "info", "CSRF test: POST form without CSRF token found");
            return {
              severity: "MEDIUM",
              category: "CSRF",
              title: "Missing CSRF Token on POST Form",
              description: `A POST form (action: ${actionAttr || "self"}) does not include a CSRF token.`,
              evidence: `Form action: ${actionAttr}\nMethod: POST\nNo csrf/token input found\nPage: ${currentUrl}`,
              remediation: "Add CSRF tokens to all state-changing forms. Use SameSite cookie attributes.",
              cwe_id: "CWE-352",
            };
          }
        }
        await emitEvent(repo, scanId, "info", "CSRF test: forms have proper tokens");
      } catch {
        /* test failed */
      }
      return null;
    }

    case "auth_test": {
      try {
        // Test with fetch without credentials instead of separate browser context
        const target = action.target || currentUrl;
        const resp = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { credentials: "omit" });
            const text = await r.text();
            return { status: r.status, body: text.slice(0, 3000), length: text.length };
          } catch {
            return { status: 0, body: "", length: 0 };
          }
        }, target);

        if (
          resp.status === 200 &&
          resp.length > 1000 &&
          !resp.body.includes("login") &&
          !resp.body.includes("sign in") &&
          !resp.body.includes("unauthorized")
        ) {
          await emitEvent(repo, scanId, "info", "Auth test: page accessible without authentication");
          return {
            severity: "HIGH",
            category: "Authentication Bypass",
            title: "Unauthenticated Access to Protected Page",
            description: `The page ${target} is accessible without authentication.`,
            evidence: `URL: ${target}\nStatus: ${resp.status}\nContent length: ${resp.length}`,
            remediation: "Implement proper authentication checks on all protected routes.",
            cwe_id: "CWE-306",
          };
        }
        await emitEvent(repo, scanId, "info", `Auth test on ${target}: properly protected`);
      } catch {
        /* test failed */
      }
      return null;
    }

    case "idor_test": {
      try {
        const url = new URL(action.target || currentUrl);
        const path = url.pathname;
        const idMatch = path.match(/\/(\d+)(\/|$)/);
        if (idMatch) {
          const originalId = parseInt(idMatch[1]);
          const testIds = [originalId + 1, originalId - 1, originalId + 100, 1];
          for (const testId of testIds) {
            const testUrl = url.toString().replace(`/${originalId}`, `/${testId}`);
            const resp = await page
              .goto(testUrl, { waitUntil: "domcontentloaded", timeout: 10000 })
              .catch(() => null);
            const status = resp?.status() || 0;
            if (status === 200) {
              const html = await page.content();
              if (
                html.length > 500 &&
                !html.toLowerCase().includes("not found") &&
                !html.toLowerCase().includes("unauthorized")
              ) {
                await page
                  .goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 })
                  .catch(() => {});
                return {
                  severity: "HIGH",
                  category: "IDOR",
                  title: "Insecure Direct Object Reference",
                  description: `Changing the ID from ${originalId} to ${testId} returns a valid response.`,
                  evidence: `Original: ${action.target || currentUrl}\nTested: ${testUrl}\nStatus: ${status}`,
                  remediation: "Implement proper authorization checks. Use UUIDs instead of sequential IDs.",
                  cwe_id: "CWE-639",
                };
              }
            }
          }
          await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
        }
        await emitEvent(repo, scanId, "info", `IDOR test: no issues found`);
      } catch {
        await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
      }
      return null;
    }

    case "api_probe": {
      try {
        const target = action.target;
        if (!target) return null;
        const resp = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { credentials: "include" });
            const text = (await r.text()).slice(0, 2000);
            return { status: r.status, body: text, headers: Object.fromEntries(r.headers.entries()) };
          } catch (e) {
            return { status: 0, body: String(e), headers: {} };
          }
        }, target);

        if (resp.status === 200) {
          const body = resp.body.toLowerCase();
          const sensitivePatterns = [
            "password",
            "secret",
            "api_key",
            "apikey",
            "private_key",
            "access_token",
            "ssn",
            "credit_card",
          ];
          if (sensitivePatterns.some((p) => body.includes(p))) {
            return {
              severity: "HIGH",
              category: "Information Disclosure",
              title: "Sensitive Data in API Response",
              description: `API endpoint ${target} returns sensitive fields.`,
              evidence: `Endpoint: ${target}\nStatus: ${resp.status}\nSensitive patterns found`,
              remediation: "Review API responses. Implement field filtering. Use DTOs.",
              cwe_id: "CWE-200",
            };
          }
        }

        const noAuthResp = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { credentials: "omit" });
            return { status: r.status, length: (await r.text()).length };
          } catch {
            return { status: 0, length: 0 };
          }
        }, target);

        if (noAuthResp.status === 200 && noAuthResp.length > 100) {
          return {
            severity: "MEDIUM",
            category: "Broken Access Control",
            title: "API Endpoint Accessible Without Authentication",
            description: `API endpoint ${target} returns data without auth.`,
            evidence: `Endpoint: ${target}\nWith auth: ${resp.status}\nWithout auth: ${noAuthResp.status} (${noAuthResp.length} chars)`,
            remediation: "Implement authentication middleware on all API endpoints.",
            cwe_id: "CWE-306",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "form_test": {
      try {
        const el = await page.$(action.target).catch(() => null);
        if (el) {
          const autocomplete = await getAttr(el, "autocomplete");
          const type = (await getAttr(el, "type")) || "";
          const name = ((await getAttr(el, "name")) || "").toLowerCase();
          if (
            (type === "password" || name.includes("password") || name.includes("secret")) &&
            autocomplete !== "off" &&
            autocomplete !== "new-password"
          ) {
            return {
              severity: "LOW",
              category: "Sensitive Data",
              title: "Password Field Allows Autocomplete",
              description: `Password field ${action.target} does not disable autocomplete.`,
              evidence: `Field: ${action.target}\nAutocomplete: ${autocomplete || "not set"}\nPage: ${currentUrl}`,
              remediation: 'Set autocomplete="off" or autocomplete="new-password" on sensitive fields.',
              cwe_id: "CWE-525",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "open_redirect": {
      try {
        const redirectPayloads = ["https://evil.com", "//evil.com", "/\\evil.com"];
        for (const payload of redirectPayloads) {
          const url = new URL(currentUrl);
          for (const param of [
            "url",
            "redirect",
            "next",
            "return",
            "returnTo",
            "redirect_uri",
            "continue",
            "dest",
          ]) {
            url.searchParams.set(param, payload);
          }
          await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: 8000 }).catch(() => null);
          const finalUrl = page.url();
          if (finalUrl.includes("evil.com")) {
            await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
            return {
              severity: "MEDIUM",
              category: "Open Redirect",
              title: "Open Redirect via URL Parameter",
              description: "The application redirects to an external domain.",
              evidence: `Tested: ${url.toString()}\nRedirected to: ${finalUrl}`,
              remediation: "Validate redirect URLs against a whitelist.",
              cwe_id: "CWE-601",
            };
          }
          await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
        }
      } catch {
        await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
      }
      return null;
    }

    case "path_traversal": {
      try {
        const payloads = ["../../etc/passwd", "....//....//etc/passwd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd"];
        const target = action.target || currentUrl;
        for (const payload of payloads) {
          const url = new URL(target);
          url.searchParams.set("file", payload);
          url.searchParams.set("path", payload);
          const resp = await page.evaluate(
            async (u: string) => {
              try {
                const r = await fetch(u, { credentials: "include" });
                return { status: r.status, body: (await r.text()).slice(0, 2000) };
              } catch {
                return { status: 0, body: "" };
              }
            },
            url.toString(),
          );
          if (resp.body.includes("root:") || resp.body.includes("[boot loader]")) {
            return {
              severity: "CRITICAL",
              category: "Path Traversal",
              title: "Local File Inclusion via Path Traversal",
              description: "The application is vulnerable to path traversal.",
              evidence: `URL: ${url.toString()}\nPayload: ${payload}\nSystem file content in response`,
              remediation: "Validate and sanitize file path inputs. Use allowlists.",
              cwe_id: "CWE-22",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "cors_test": {
      try {
        const target = action.target || currentUrl;
        const resp = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { method: "OPTIONS", headers: { Origin: "https://evil.com" } });
            return {
              acao: r.headers.get("access-control-allow-origin") || "",
              acac: r.headers.get("access-control-allow-credentials") || "",
            };
          } catch {
            return { acao: "", acac: "" };
          }
        }, target);

        if (resp.acao === "*" && resp.acac === "true") {
          return {
            severity: "HIGH",
            category: "CORS Misconfiguration",
            title: "CORS Allows All Origins with Credentials",
            description: "The server returns ACAO: * with ACAC: true.",
            evidence: `URL: ${target}\nACOA: ${resp.acao}\nACAC: ${resp.acac}`,
            remediation: "Never use wildcard with credentials. Implement strict origin whitelist.",
            cwe_id: "CWE-942",
          };
        }
        if (resp.acao === "https://evil.com") {
          return {
            severity: "HIGH",
            category: "CORS Misconfiguration",
            title: "CORS Reflects Arbitrary Origin",
            description: "The server reflects any Origin header.",
            evidence: `URL: ${target}\nSent: https://evil.com\nReturned: ${resp.acao}`,
            remediation: "Validate Origin header against a whitelist.",
            cwe_id: "CWE-942",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "clickjacking_test": {
      try {
        const target = action.target || currentUrl;
        const resp = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { credentials: "include" });
            return {
              xfo: r.headers.get("x-frame-options") || "",
              csp: r.headers.get("content-security-policy") || "",
            };
          } catch {
            return { xfo: "", csp: "" };
          }
        }, target);

        const hasXFO = resp.xfo.toLowerCase().includes("deny") || resp.xfo.toLowerCase().includes("sameorigin");
        const hasCSPFrame = resp.csp.includes("frame-ancestors");

        if (!hasXFO && !hasCSPFrame) {
          return {
            severity: "MEDIUM",
            category: "Clickjacking",
            title: "Missing Clickjacking Protection",
            description: `Page ${target} lacks X-Frame-Options and CSP frame-ancestors.`,
            evidence: `X-Frame-Options: ${resp.xfo || "not set"}\nCSP: ${resp.csp || "not set"}`,
            remediation: "Set X-Frame-Options: DENY. Add frame-ancestors to CSP.",
            cwe_id: "CWE-1021",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "sensitive_exposure": {
      try {
        const html = await page.content();
        const jsContent = await page.evaluate(() => {
          return Array.from(document.querySelectorAll("script:not([src])"))
            .map((s) => s.textContent || "")
            .join("\n");
        });
        const combined = html + "\n" + jsContent;

        const patterns: Array<{ regex: RegExp; name: string; severity: "HIGH" | "MEDIUM" | "CRITICAL" }> = [
          { regex: /(?:api[_-]?key|apikey)\s*[:=]\s*["']([a-zA-Z0-9_\-]{20,})["']/i, name: "API Key", severity: "HIGH" },
          { regex: /(?:secret[_-]?key|secretkey)\s*[:=]\s*["']([a-zA-Z0-9_\-]{20,})["']/i, name: "Secret Key", severity: "CRITICAL" },
          { regex: /(?:aws[_-]?access|AKIA)[A-Z0-9]{12,}/i, name: "AWS Access Key", severity: "CRITICAL" },
          { regex: /(?:password|passwd|pwd)\s*[:=]\s*["']([^"']{4,})["']/i, name: "Hardcoded Password", severity: "HIGH" },
          { regex: /(?:Bearer\s+)[a-zA-Z0-9_\-.]{20,}/i, name: "Bearer Token", severity: "HIGH" },
          { regex: /(?:ghp_|gho_|ghs_|ghr_)[a-zA-Z0-9]{36,}/i, name: "GitHub Token", severity: "CRITICAL" },
          { regex: /sk-[a-zA-Z0-9]{20,}/i, name: "OpenAI/Stripe Key", severity: "CRITICAL" },
          { regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/i, name: "PEM Private Key", severity: "CRITICAL" },
          { regex: /(?:mongodb(?:\+srv)?:\/\/)[^\s"']+/i, name: "MongoDB Connection String", severity: "CRITICAL" },
          { regex: /(?:postgres|mysql|redis):\/\/[^\s"']+/i, name: "Database Connection String", severity: "CRITICAL" },
        ];

        for (const { regex, name, severity } of patterns) {
          const match = combined.match(regex);
          if (match) {
            const evidence = match[0].length > 60 ? match[0].slice(0, 60) + "..." : match[0];
            return {
              severity,
              category: "Sensitive Data Exposure",
              title: `${name} Exposed in Page Source`,
              description: `A ${name.toLowerCase()} was found hardcoded in the page source.`,
              evidence: `Pattern: ${name}\nFound: ${evidence}\nPage: ${currentUrl}`,
              remediation: "Never hardcode secrets in frontend code. Rotate exposed credentials.",
              cwe_id: "CWE-798",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "jwt_test": {
      try {
        const cookies = await getCookies(page);
        const lsData = await page.evaluate(() => {
          const items: Record<string, string> = {};
          for (let i = 0; i < window.localStorage.length; i++) {
            const k = window.localStorage.key(i);
            if (k) items[k] = window.localStorage.getItem(k) || "";
          }
          return items;
        });

        const allTokens: Array<{ source: string; name: string; value: string }> = [];
        for (const c of cookies) {
          if (c.value.split(".").length === 3 && c.value.length > 50) {
            allTokens.push({ source: "cookie", name: c.name, value: c.value });
          }
        }
        for (const [k, v] of Object.entries(lsData)) {
          if (typeof v === "string" && v.split(".").length === 3 && v.length > 50) {
            allTokens.push({ source: "localStorage", name: k, value: v });
          }
        }

        for (const token of allTokens) {
          try {
            const [headerB64, payloadB64] = token.value.split(".");
            const header = JSON.parse(atob(headerB64));
            const payload = JSON.parse(atob(payloadB64));

            if (header.alg === "none" || header.alg === "None" || header.alg === "NONE") {
              return {
                severity: "CRITICAL",
                category: "JWT",
                title: "JWT Uses 'none' Algorithm",
                description: `JWT in ${token.source} (${token.name}) uses algorithm "none".`,
                evidence: `Source: ${token.source}:${token.name}\nHeader: ${JSON.stringify(header)}`,
                remediation: "Reject tokens with 'none' algorithm. Use RS256 or ES256.",
                cwe_id: "CWE-345",
              };
            }
            if (!payload.exp) {
              return {
                severity: "MEDIUM",
                category: "JWT",
                title: "JWT Token Without Expiration",
                description: `JWT in ${token.source} (${token.name}) has no 'exp' claim.`,
                evidence: `Source: ${token.source}:${token.name}\nPayload keys: ${Object.keys(payload).join(", ")}`,
                remediation: "Always set an expiration (exp) claim on JWT tokens.",
                cwe_id: "CWE-613",
              };
            }
          } catch {
            /* not a valid JWT */
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "session_test": {
      try {
        const cookies = await getCookies(page);
        const sessionCookies = cookies.filter(
          (c: any) =>
            c.name.toLowerCase().includes("session") ||
            c.name.toLowerCase().includes("sid") ||
            c.name.toLowerCase().includes("token") ||
            c.name.toLowerCase().includes("auth"),
        );

        for (const cookie of sessionCookies) {
          if (!cookie.httpOnly) {
            return {
              severity: "MEDIUM",
              category: "Session Management",
              title: `Session Cookie "${cookie.name}" Missing HttpOnly`,
              description: `Cookie "${cookie.name}" is accessible via JavaScript.`,
              evidence: `Cookie: ${cookie.name}\nHttpOnly: false\nSecure: ${cookie.secure}`,
              remediation: "Set the HttpOnly flag on all session cookies.",
              cwe_id: "CWE-1004",
            };
          }
          if (!cookie.secure && currentUrl.startsWith("https")) {
            return {
              severity: "MEDIUM",
              category: "Session Management",
              title: `Session Cookie "${cookie.name}" Missing Secure Flag`,
              description: `Cookie "${cookie.name}" can be sent over HTTP.`,
              evidence: `Cookie: ${cookie.name}\nSecure: false`,
              remediation: "Set the Secure flag on all session cookies.",
              cwe_id: "CWE-614",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "rate_limit_test": {
      try {
        const target = action.target || currentUrl;
        const results = await page.evaluate(async (url: string) => {
          const promises = [];
          for (let i = 0; i < 20; i++) {
            promises.push(
              fetch(url, { credentials: "include" })
                .then((r) => r.status)
                .catch(() => 0),
            );
          }
          return Promise.all(promises);
        }, target);

        const successCount = results.filter((s: number) => s === 200).length;
        const rateLimited = results.some((s: number) => s === 429);

        if (successCount === 20 && !rateLimited) {
          return {
            severity: "LOW",
            category: "Rate Limiting",
            title: "No Rate Limiting Detected",
            description: `Endpoint ${target} accepted all 20 rapid requests.`,
            evidence: `Endpoint: ${target}\nRequests: 20\nSuccessful: ${successCount}\nRate limited: false`,
            remediation: "Implement rate limiting on all endpoints.",
            cwe_id: "CWE-770",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "command_injection": {
      try {
        const el = await page.$(action.target).catch(() => null);
        if (el) {
          const payloads = [
            action.payload || "; echo pentest_marker_12345",
            "| echo pentest_marker_12345",
            "$(echo pentest_marker_12345)",
          ];
          for (const payload of payloads) {
            await clearAndType(page, el, "");
            await clearAndType(page, el, payload);
            await page.keyboard.press("Enter");
            await waitForTimeout(2000);
            const html = await page.content();
            if (html.includes("pentest_marker_12345")) {
              await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
              return {
                severity: "CRITICAL",
                category: "Command Injection",
                title: `OS Command Injection in ${action.target}`,
                description: `Input field ${action.target} is vulnerable to OS command injection.`,
                evidence: `Payload: ${payload}\nTarget: ${action.target}\nMarker found in response`,
                remediation: "Never pass user input to OS commands. Use parameterized system calls.",
                cwe_id: "CWE-78",
              };
            }
            await page.goBack().catch(() => {});
            await waitForTimeout(500);
          }
        }
      } catch {
        await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
      }
      return null;
    }

    case "file_upload_test": {
      try {
        const fileInput = await page.$(action.target || 'input[type="file"]').catch(() => null);
        if (fileInput) {
          const accept = (await getAttr(fileInput, "accept")) || "";
          if (!accept || accept === "*" || accept === "*/*") {
            return {
              severity: "MEDIUM",
              category: "File Upload",
              title: "Unrestricted File Upload",
              description: `File upload field does not restrict accepted file types.`,
              evidence: `Selector: ${action.target || 'input[type="file"]'}\nAccept: ${accept || "not set"}`,
              remediation: "Restrict file uploads to specific safe types. Validate MIME types server-side.",
              cwe_id: "CWE-434",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "graphql_test": {
      try {
        const endpoints = [
          action.target || `${new URL(currentUrl).origin}/graphql`,
          `${new URL(currentUrl).origin}/api/graphql`,
          `${new URL(currentUrl).origin}/gql`,
        ];
        for (const endpoint of endpoints) {
          const resp = await page.evaluate(async (url: string) => {
            try {
              const r = await fetch(url, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: "{ __schema { types { name } } }" }),
                credentials: "include",
              });
              return { status: r.status, body: (await r.text()).slice(0, 2000) };
            } catch {
              return { status: 0, body: "" };
            }
          }, endpoint);

          if (resp.status === 200 && resp.body.includes("__schema")) {
            return {
              severity: "MEDIUM",
              category: "GraphQL",
              title: "GraphQL Introspection Enabled",
              description: `GraphQL endpoint ${endpoint} has introspection enabled.`,
              evidence: `Endpoint: ${endpoint}\nQuery: { __schema { types { name } } }`,
              remediation: "Disable GraphQL introspection in production.",
              cwe_id: "CWE-200",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "websocket_test": {
      try {
        const wsInfo = await page.evaluate(() => {
          const scripts = Array.from(document.querySelectorAll("script"))
            .map((s) => s.textContent || "")
            .join("\n");
          const wsUrls: string[] = [];
          const wsMatch = scripts.matchAll(/(?:new\s+WebSocket|ws:\/\/|wss:\/\/)([^\s"'`),]+)/gi);
          for (const m of wsMatch) wsUrls.push(m[1] || m[0]);
          return wsUrls;
        });

        for (const wsUrl of wsInfo) {
          if (wsUrl.startsWith("ws://") && currentUrl.startsWith("https://")) {
            return {
              severity: "MEDIUM",
              category: "WebSocket",
              title: "Insecure WebSocket Connection (ws://)",
              description: "Page uses unencrypted WebSocket while served over HTTPS.",
              evidence: `WebSocket URL: ${wsUrl}\nPage: ${currentUrl}`,
              remediation: "Use wss:// for all WebSocket connections.",
              cwe_id: "CWE-319",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "prototype_pollution": {
      try {
        const polluted = await page.evaluate(() => {
          const obj: any = {};
          if (obj.polluted) return true;
          const params = new URLSearchParams(window.location.search);
          for (const [key] of params) {
            if (key.includes("__proto__") || key.includes("constructor") || key.includes("prototype")) return true;
          }
          return false;
        });

        if (polluted === true) {
          return {
            severity: "HIGH",
            category: "Prototype Pollution",
            title: "Prototype Pollution Detected",
            description: "Signs of prototype pollution vulnerability found.",
            evidence: `Page: ${currentUrl}\nPollution indicators found`,
            remediation: "Sanitize input used in object property assignment. Freeze Object.prototype.",
            cwe_id: "CWE-1321",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "error_disclosure": {
      try {
        const target = action.target || currentUrl;
        const errorUrls = [
          `${new URL(target).origin}/api/nonexistent_endpoint_test_12345`,
          `${new URL(target).origin}/.env`,
          `${new URL(target).origin}/debug`,
          `${new URL(target).origin}/server-status`,
        ];

        for (const errorUrl of errorUrls) {
          const resp = await page.evaluate(async (url: string) => {
            try {
              const r = await fetch(url, { credentials: "include" });
              return { status: r.status, body: (await r.text()).slice(0, 3000) };
            } catch {
              return { status: 0, body: "" };
            }
          }, errorUrl);

          const body = resp.body.toLowerCase();
          const stackTracePatterns = [
            "stack trace",
            "traceback",
            "at module",
            "exception in",
            "node_modules",
            "phpinfo()",
            "server_software",
          ];

          if (resp.status >= 400 && stackTracePatterns.some((p) => body.includes(p))) {
            return {
              severity: "MEDIUM",
              category: "Information Disclosure",
              title: "Stack Trace / Debug Information Exposed",
              description: `Error responses from ${errorUrl} contain debug information.`,
              evidence: `URL: ${errorUrl}\nStatus: ${resp.status}\nDebug info found`,
              remediation: "Disable debug mode in production. Implement custom error pages.",
              cwe_id: "CWE-209",
            };
          }

          if (errorUrl.includes(".env") && resp.status === 200 && (body.includes("db_") || body.includes("api_key"))) {
            return {
              severity: "CRITICAL",
              category: "Information Disclosure",
              title: ".env File Publicly Accessible",
              description: `The .env file is publicly accessible.`,
              evidence: `URL: ${errorUrl}\nStatus: ${resp.status}`,
              remediation: "Block access to .env files via web server configuration.",
              cwe_id: "CWE-538",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "header_check": {
      try {
        const target = action.target || currentUrl;
        const headers = await page.evaluate(async (url: string) => {
          try {
            const r = await fetch(url, { credentials: "include" });
            return Object.fromEntries(r.headers.entries());
          } catch {
            return {};
          }
        }, target);

        const missing: string[] = [];
        if (!headers["strict-transport-security"]) missing.push("Strict-Transport-Security");
        if (!headers["content-security-policy"]) missing.push("Content-Security-Policy");
        if (!headers["x-content-type-options"]) missing.push("X-Content-Type-Options");
        if (!headers["referrer-policy"]) missing.push("Referrer-Policy");
        if (!headers["permissions-policy"]) missing.push("Permissions-Policy");

        if (missing.length >= 3) {
          return {
            severity: "MEDIUM",
            category: "Security Headers",
            title: `Missing ${missing.length} Security Headers`,
            description: `Missing: ${missing.join(", ")}.`,
            evidence: `URL: ${target}\nMissing: ${missing.join(", ")}`,
            remediation: `Add: ${missing.join(", ")}.`,
            cwe_id: "CWE-693",
          };
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    case "cookie_test": {
      try {
        const cookies = await getCookies(page);
        for (const cookie of cookies) {
          if (cookie.sameSite === "None" && !cookie.secure) {
            return {
              severity: "MEDIUM",
              category: "Cookie Security",
              title: `Cookie "${cookie.name}" has SameSite=None without Secure`,
              description: `Cookie "${cookie.name}" is misconfigured.`,
              evidence: `Cookie: ${cookie.name}\nSameSite: None\nSecure: false`,
              remediation: "Use SameSite=Lax or add Secure flag.",
              cwe_id: "CWE-614",
            };
          }
        }
      } catch {
        /* test failed */
      }
      return null;
    }

    default:
      await emitEvent(repo, scanId, "info", `Action ${action.type}: ${action.description}`);
      return null;
  }
}

// ─── Modal Handling ──────────────────────────────────────────────────────────

async function dismissModal(page: Page): Promise<boolean> {
  const hasModal = await page
    .evaluate(() => {
      const indicators = [
        "[role='dialog']",
        "[role='alertdialog']",
        "[aria-modal='true']",
        ".modal",
        ".dialog",
        ".overlay",
        ".popup",
        "[class*='modal' i]",
        "[class*='dialog' i]",
        "[class*='overlay' i]",
        "[data-state='open']",
        "[data-headlessui-state='open']",
      ];
      for (const sel of indicators) {
        const el = document.querySelector(sel);
        if (el) {
          const rect = el.getBoundingClientRect();
          if (rect.width > 50 && rect.height > 50) return true;
        }
      }
      return false;
    })
    .catch(() => false);

  if (!hasModal) return false;

  // Strategy 1: Click close button
  const closeSelectors = [
    "[role='dialog'] button[aria-label*='close' i]",
    "[role='dialog'] button[aria-label*='dismiss' i]",
    "[aria-modal='true'] button[aria-label*='close' i]",
    "[class*='modal' i] button[aria-label*='close' i]",
    "[class*='modal' i] button[class*='close' i]",
    "[class*='dialog' i] button[class*='close' i]",
    "button[class*='close' i]",
  ];

  for (const sel of closeSelectors) {
    const loc = locator(page, sel);
    if (await loc.isVisible({ timeout: 500 })) {
      await loc.click();
      await waitForTimeout(500);
      return true;
    }
  }

  // Strategy 2: Press Escape
  await page.keyboard.press("Escape");
  await waitForTimeout(500);
  const stillOpen = await page
    .evaluate(() => {
      const el = document.querySelector("[role='dialog'], [aria-modal='true'], [class*='modal' i]");
      return el ? el.getBoundingClientRect().width > 50 : false;
    })
    .catch(() => false);
  if (!stillOpen) return true;

  // Strategy 3: Click outside modal
  try {
    await page.mouse.click(10, 10);
    await waitForTimeout(500);
  } catch {}

  return true;
}

// ─── Clickable Elements Discovery ────────────────────────────────────────────

async function getClickableElements(
  page: Page,
): Promise<Array<{ selector: string; text: string; tag: string }>> {
  return page.evaluate(() => {
    const results: Array<{ selector: string; text: string; tag: string }> = [];
    const seen = new Set<string>();

    function getSelector(el: Element): string {
      if (el.id) return `#${el.id}`;
      const testId = el.getAttribute("data-testid");
      if (testId) return `[data-testid="${testId}"]`;
      const parent = el.parentElement;
      if (!parent) return el.tagName.toLowerCase();
      const siblings = Array.from(parent.children).filter((c) => c.tagName === el.tagName);
      const index = siblings.indexOf(el);
      const base = el.tagName.toLowerCase();
      if (siblings.length === 1) return `${getSelector(parent)} > ${base}`;
      return `${getSelector(parent)} > ${base}:nth-of-type(${index + 1})`;
    }

    // Sidebar & nav
    const navSelectors = [
      "aside a",
      "aside button",
      "nav a",
      "nav button",
      "[role='navigation'] a",
      "[role='navigation'] button",
      ".sidebar a",
      ".sidebar button",
      "[role='menuitem']",
      "[role='tab']",
      "[role='treeitem']",
    ];
    for (const sel of navSelectors) {
      document.querySelectorAll(sel).forEach((el) => {
        const text = (el.textContent || "").trim();
        if (!text || text.length > 50 || seen.has(text)) return;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        seen.add(text);
        results.push({ selector: getSelector(el), text, tag: "nav" });
      });
    }

    // Content area
    const contentSelectors = [
      "main a",
      "main button",
      "[role='main'] a",
      "[role='main'] button",
      "[role='listitem'] a",
      "[role='listitem'] button",
      "[class*='card' i] a",
      "[class*='card' i] button",
      "a[href]:not([href='#']):not([href=''])",
      "button:not([disabled])",
    ];
    for (const sel of contentSelectors) {
      document.querySelectorAll(sel).forEach((el) => {
        const text = (el.textContent || "").trim();
        if (!text || text.length > 60 || seen.has(text) || text.length < 2) return;
        if (el.tagName === "A") {
          const href = el.getAttribute("href") || "";
          if (href.startsWith("http") && !href.includes(window.location.hostname)) return;
          if (href.startsWith("mailto:") || href.startsWith("tel:")) return;
        }
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0 || rect.top > window.innerHeight || rect.bottom < 0) return;
        seen.add(text);
        results.push({ selector: getSelector(el), text, tag: el.tagName === "A" ? "link" : "button" });
      });
    }

    return results;
  });
}

// ─── Passive Security Monitor ────────────────────────────────────────────────

async function runPassiveMonitor(
  page: Page,
  currentUrl: string,
  pageData: PageData,
  allFindings: Finding[],
  networkRequests: PageData["networkRequests"],
  responseHeaders: Map<string, Record<string, string>>,
  scanId: string,
  repo: ScanRepo,
): Promise<void> {
  // 1. Cookie security analysis
  for (const cookie of pageData.cookies) {
    const name = cookie.name.toLowerCase();
    const isSessionCookie =
      name.includes("session") ||
      name.includes("token") ||
      name.includes("auth") ||
      name.includes("sid") ||
      name.includes("jwt");
    if (!isSessionCookie) continue;
    if (allFindings.some((f) => f.title.includes(cookie.name))) continue;

    if (!cookie.httpOnly) {
      allFindings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Cookie Security",
          title: `Session cookie "${cookie.name}" missing HttpOnly flag`,
          description: `Cookie "${cookie.name}" is accessible via JavaScript.`,
          evidence: `Cookie: ${cookie.name}, HttpOnly: false, Secure: ${cookie.secure}, SameSite: ${cookie.sameSite || "not set"}, Page: ${currentUrl}`,
          remediation: "Set the HttpOnly flag on all session cookies.",
          cwe_id: "CWE-1004",
        }),
      );
      await emitEvent(repo, scanId, "finding", `[MEDIUM] Cookie "${cookie.name}" missing HttpOnly`, {
        severity: "MEDIUM",
      });
    }
    if (!cookie.secure && currentUrl.startsWith("https")) {
      if (!allFindings.some((f) => f.title.includes(cookie.name) && f.title.includes("Secure"))) {
        allFindings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "Cookie Security",
            title: `Session cookie "${cookie.name}" missing Secure flag`,
            description: "Cookie can be sent over unencrypted HTTP.",
            evidence: `Cookie: ${cookie.name}, Secure: false, Page: ${currentUrl}`,
            remediation: "Set the Secure flag on all session cookies.",
            cwe_id: "CWE-614",
          }),
        );
        await emitEvent(repo, scanId, "finding", `[MEDIUM] Cookie "${cookie.name}" missing Secure`, {
          severity: "MEDIUM",
        });
      }
    }
  }

  // 2. localStorage/sessionStorage sensitive data
  const storageData = await page
    .evaluate(() => {
      const ls: Record<string, string> = {};
      const ss: Record<string, string> = {};
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k) ls[k] = (localStorage.getItem(k) || "").slice(0, 500);
      }
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k) ss[k] = (sessionStorage.getItem(k) || "").slice(0, 500);
      }
      return { localStorage: ls, sessionStorage: ss };
    })
    .catch(() => ({ localStorage: {}, sessionStorage: {} }));

  for (const [storeName, store] of [
    ["localStorage", storageData.localStorage],
    ["sessionStorage", storageData.sessionStorage],
  ] as const) {
    for (const [key, value] of Object.entries(store)) {
      const kl = key.toLowerCase();
      if (
        typeof value === "string" &&
        value.split(".").length === 3 &&
        value.length > 50 &&
        (kl.includes("token") || kl.includes("jwt") || kl.includes("auth"))
      ) {
        if (!allFindings.some((f) => f.title.includes(storeName) && f.title.includes("JWT"))) {
          allFindings.push(
            makeFinding({
              severity: "MEDIUM",
              category: "Sensitive Data Storage",
              title: `JWT token stored in ${storeName} (${key})`,
              description: `A JWT token in ${storeName} is accessible via JavaScript.`,
              evidence: `Key: ${key}, Value: ${value.slice(0, 30)}..., Page: ${currentUrl}`,
              remediation: "Prefer HttpOnly cookies for session tokens.",
              cwe_id: "CWE-922",
            }),
          );
        }
      }
      if (kl.includes("password") || kl.includes("secret") || kl.includes("private_key") || kl.includes("api_key")) {
        if (!allFindings.some((f) => f.title.includes(key))) {
          allFindings.push(
            makeFinding({
              severity: "HIGH",
              category: "Sensitive Data Storage",
              title: `Sensitive data "${key}" found in ${storeName}`,
              description: `Key "${key}" in ${storeName} likely contains sensitive data.`,
              evidence: `Key: ${key}, Storage: ${storeName}, Page: ${currentUrl}`,
              remediation: "Never store passwords, secrets, or API keys in browser storage.",
              cwe_id: "CWE-922",
            }),
          );
        }
      }
    }
  }

  // 3. Security headers check
  const pageHdrs = responseHeaders.get(currentUrl) || {};
  if (
    Object.keys(pageHdrs).length > 0 &&
    !allFindings.some((f) => f.title.includes("Security Headers") && f.evidence?.includes(currentUrl))
  ) {
    const missing: string[] = [];
    if (!pageHdrs["strict-transport-security"]) missing.push("Strict-Transport-Security");
    if (!pageHdrs["content-security-policy"]) missing.push("Content-Security-Policy");
    if (!pageHdrs["x-content-type-options"]) missing.push("X-Content-Type-Options");
    if (
      !pageHdrs["x-frame-options"] &&
      !pageHdrs["content-security-policy"]?.includes("frame-ancestors")
    )
      missing.push("X-Frame-Options");
    if (!pageHdrs["referrer-policy"]) missing.push("Referrer-Policy");

    if (missing.length >= 3 && !allFindings.some((f) => f.title.includes("Missing") && f.title.includes("Security Headers"))) {
      allFindings.push(
        makeFinding({
          severity: "MEDIUM",
          category: "Security Headers",
          title: `Missing ${missing.length} security headers`,
          description: `Missing: ${missing.join(", ")}.`,
          evidence: `URL: ${currentUrl}, Missing: ${missing.join(", ")}`,
          remediation: `Add: ${missing.join(", ")}.`,
          cwe_id: "CWE-693",
        }),
      );
    }

    for (const hdr of ["server", "x-powered-by", "x-aspnet-version"]) {
      const val = pageHdrs[hdr];
      if (val && /\d+\.\d+/.test(val) && !allFindings.some((f) => f.title.includes(hdr))) {
        allFindings.push(
          makeFinding({
            severity: "LOW",
            category: "Information Disclosure",
            title: `Version disclosed in ${hdr} header: ${val}`,
            description: `The ${hdr} header reveals software version information.`,
            evidence: `${hdr}: ${val}, URL: ${currentUrl}`,
            remediation: `Remove version information from the ${hdr} header.`,
            cwe_id: "CWE-200",
          }),
        );
      }
    }
  }

  // 4. Form security - CSRF
  for (const form of pageData.forms) {
    if (form.method === "POST") {
      const hasToken = form.inputs.some((i) => /csrf|token|_token|authenticity/i.test(i));
      if (!hasToken && !allFindings.some((f) => f.title.includes("CSRF") && f.evidence?.includes(form.action))) {
        allFindings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "CSRF",
            title: "POST form missing CSRF token",
            description: `A POST form (action: ${form.action}) has no CSRF protection.`,
            evidence: `Form: ${form.action}, Method: POST, Inputs: ${form.inputs.join(", ")}, Page: ${currentUrl}`,
            remediation: "Add CSRF tokens to all state-changing forms.",
            cwe_id: "CWE-352",
          }),
        );
      }
    }
  }

  // 5. Sensitive data in inline scripts
  const inlineSecrets = await page
    .evaluate(() => {
      const content = Array.from(document.querySelectorAll("script:not([src])"))
        .map((s) => s.textContent || "")
        .join("\n");
      const found: string[] = [];
      const patterns: Array<[string, string]> = [
        ["(?:api[_-]?key|apikey)\\s*[:=]\\s*[\"']([a-zA-Z0-9_\\-]{20,})[\"']", "API Key"],
        ["(?:secret[_-]?key|secretkey)\\s*[:=]\\s*[\"']([a-zA-Z0-9_\\-]{20,})[\"']", "Secret Key"],
        ["(?:password|passwd)\\s*[:=]\\s*[\"']([^\"']{4,})[\"']", "Hardcoded Password"],
        ["(?:aws[_-]?access|AKIA)[A-Z0-9]{12,}", "AWS Key"],
        ["(?:ghp_|gho_|ghs_)[a-zA-Z0-9]{36,}", "GitHub Token"],
        ["sk-[a-zA-Z0-9]{20,}", "Stripe/OpenAI Key"],
        ["-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private Key"],
        ["(?:mongodb\\+srv|postgres|mysql|redis)://[^\\s\"']+", "Database Connection String"],
      ];
      for (const [regex, name] of patterns) {
        if (new RegExp(regex, "i").test(content)) found.push(name);
      }
      return found;
    })
    .catch(() => []);

  for (const secretType of inlineSecrets) {
    if (!allFindings.some((f) => f.title.includes(secretType))) {
      allFindings.push(
        makeFinding({
          severity: secretType.includes("Password") || secretType.includes("Key") ? "CRITICAL" : "HIGH",
          category: "Sensitive Data Exposure",
          title: `${secretType} exposed in inline JavaScript`,
          description: `A ${secretType.toLowerCase()} was found in an inline script.`,
          evidence: `Type: ${secretType}, Page: ${currentUrl}`,
          remediation: "Never hardcode secrets in frontend code. Rotate exposed credentials.",
          cwe_id: "CWE-798",
        }),
      );
    }
  }

  // 6. Auth tokens in URL query params
  const recentRequests = networkRequests.slice(-50);
  for (const req of recentRequests) {
    try {
      const u = new URL(req.url);
      for (const [param, value] of u.searchParams) {
        if (/token|key|secret|password|auth|session|jwt/i.test(param) && value.length > 10) {
          if (!allFindings.some((f) => f.title.includes("token in URL") || f.title.includes("credential in URL"))) {
            allFindings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "Sensitive Data Exposure",
                title: `Auth token/credential passed in URL parameter "${param}"`,
                description: `Sensitive parameter "${param}" is in the URL query string.`,
                evidence: `URL: ${u.origin}${u.pathname}?${param}=<redacted>, Page: ${currentUrl}`,
                remediation: "Send tokens in HTTP headers or cookies, not URL parameters.",
                cwe_id: "CWE-598",
              }),
            );
          }
        }
      }
    } catch {}
  }
}

// ─── Main Scan Function ──────────────────────────────────────────────────────

export async function runBrowserScan(
  scanId: string,
  options: BrowserScanOptions,
  env: Env,
  repo: ScanRepo,
): Promise<Finding[]> {
  const r2 = env.SCREENSHOTS;

  await repo.updateStatus(scanId, "running", {
    progress: { completed: 0, total: 0, currentCheck: "Launching browser" },
  });

  await emitEvent(repo, scanId, "scan_start", `Starting browser scan on ${options.url}`);

  let browser: Browser | null = null;
  const allFindings: Finding[] = [];

  try {
    await emitEvent(repo, scanId, "info", "Launching headless browser...");
    browser = await puppeteer.launch(env.BROWSER);

    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setUserAgent(
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    );

    // Remove webdriver flag
    await addInitScript(page, () => {
      Object.defineProperty(navigator, "webdriver", { get: () => false });
      Object.defineProperty(navigator, "plugins", { get: () => [1, 2, 3, 4, 5] });
      Object.defineProperty(navigator, "languages", { get: () => ["en-US", "en"] });
      const origGetContext = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function (type: string, ...args: any[]) {
        if (type === "webgl" || type === "webgl2") {
          try {
            return origGetContext.call(this, type, ...args);
          } catch {
            return null;
          }
        }
        return origGetContext.call(this, type, ...args);
      };
    });

    // Track network requests
    const networkRequests: PageData["networkRequests"] = [];
    const responseHeaders = new Map<string, Record<string, string>>();
    const discoveredApiEndpoints = new Set<string>();
    const discoveredJsRoutes = new Set<string>();

    page.on("request", (req) => {
      const reqUrl = req.url();
      if (/\/(track|beacon|vitals|analytics|collect|pixel|telemetry|heartbeat|identify)\b/i.test(reqUrl)) return;
      if (/\.(png|jpg|gif|svg|woff2?|ttf|ico|webp)(\?|$)/i.test(reqUrl)) return;
      if (networkRequests.length > 500) networkRequests.splice(0, 100);
      networkRequests.push({
        url: reqUrl,
        method: req.method(),
        status: 0,
        headers: req.headers(),
      });
    });

    page.on("response", async (resp) => {
      const existing = networkRequests.find((r) => r.url === resp.url() && r.status === 0);
      if (existing) {
        existing.status = resp.status();
        responseHeaders.set(resp.url(), resp.headers());
      }

      const url = resp.url();

      // Intercept API calls
      try {
        const parsedUrl = new URL(url);
        const path = parsedUrl.pathname;
        const isTracking =
          /\/(track|beacon|vitals|analytics|collect|pixel|telemetry|log|ping|heartbeat|identify|event)\b/i.test(path);
        if (
          !isTracking &&
          (path.includes("/api/") ||
            path.includes("/graphql") ||
            path.includes("/rest/") ||
            path.includes("/v1/") ||
            path.includes("/v2/")) &&
          resp.status() >= 200 &&
          resp.status() < 400
        ) {
          discoveredApiEndpoints.add(`${parsedUrl.origin}${path}`);
        }
      } catch {}

      // Analyze JS bundles for hidden routes
      try {
        const ct = resp.headers()["content-type"] || "";
        if ((ct.includes("javascript") || url.endsWith(".js")) && resp.status() === 200) {
          const body = await resp.text().catch(() => "");
          if (body.length > 0 && body.length < 2_000_000) {
            const origin = new URL(url).origin;
            const routePatterns = [
              /(?:path|route|to|href|url|pathname|redirect|navigate)\s*[:=]\s*["'`](\/[a-zA-Z0-9\-_/:.]+)["'`]/g,
              /(?:get|post|put|delete|patch|router\.)\s*\(\s*["'`](\/[a-zA-Z0-9\-_/:.*]+)["'`]/g,
              /["'`](\/(?:api|admin|dashboard|settings|profile|account|billing|team|members|users|projects|analytics|integrations|webhooks|reports|security|audit|logs|sessions|tokens|oauth|roles|permissions|organizations?|workspaces?|notifications|subscriptions|manage|internal|console|panel|portal)(?:\/[a-zA-Z0-9\-_/:]+)?)["'`]/g,
            ];
            for (const pattern of routePatterns) {
              let match;
              while ((match = pattern.exec(body)) !== null) {
                const routePath = match[1];
                if (routePath.includes(".map") || routePath.includes(".js") || routePath.length > 100) continue;
                const cleanPath = routePath.replace(/\/:[a-zA-Z]+/g, "/1");
                discoveredJsRoutes.add(`${origin}${cleanPath}`);
              }
            }
          }
        }
      } catch {}
    });

    // Track console
    const consoleLogs: string[] = [];
    page.on("console", (msg) => {
      consoleLogs.push(`[${msg.type()}] ${msg.text()}`);
    });

    // Navigate to target
    await emitEvent(repo, scanId, "info", `Navigating to ${options.url}...`);
    await page.goto(options.url, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await waitForNetworkIdle(page, 10000);
    await waitForTimeout(3000);
    await emitEvent(repo, scanId, "info", `Page loaded: ${await page.title()}`);
    await takeScreenshot(page, scanId, "00-initial", r2, repo);

    // Check for error boundary
    const hasError = await page.evaluate(() => {
      const text = document.body?.innerText || "";
      return text.includes("Something went wrong") || text.includes("Application error");
    });
    if (hasError) {
      await emitEvent(repo, scanId, "info", "Page shows error boundary, reloading...");
      await page.reload({ waitUntil: "networkidle0", timeout: 15_000 }).catch(() => {});
      await waitForTimeout(3000);
    }

    // Attempt login
    let loggedIn = false;
    if (options.credentials) {
      loggedIn = await attemptLogin(page, scanId, repo, r2, options.credentials);

      if (!loggedIn) {
        const baseUrl = new URL(options.url);
        const loginPaths = ["/login", "/signin", "/sign-in", "/auth/login", "/auth/signin", "/auth"];

        for (const path of loginPaths) {
          const tryUrl = `${baseUrl.origin}${path}`;
          await emitEvent(repo, scanId, "info", `Trying login at ${tryUrl}...`);
          try {
            await page.goto(tryUrl, { waitUntil: "domcontentloaded", timeout: 8000 });
            await waitForNetworkIdle(page, 8000);
            await waitForTimeout(3000);

            const emailField = await findInput(page, [
              'input[type="email"]',
              'input[name="email"]',
              'input[name="username"]',
              'input[placeholder*="email" i]',
            ]);
            if (emailField) {
              await emitEvent(repo, scanId, "info", `Found login form at ${tryUrl}!`);
              await takeScreenshot(page, scanId, "02-login-found", r2, repo);
              loggedIn = await attemptLogin(page, scanId, repo, r2, options.credentials);
              if (loggedIn) break;
            }
          } catch {
            /* skip */
          }
        }
      }
    }

    // Crawl and analyze pages
    const visited = new Set<string>();
    const toVisit: string[] = [page.url()];
    const maxPages = options.maxPages || 30;
    let pageCount = 0;

    // Interactive UI exploration after login
    if (loggedIn) {
      await emitEvent(repo, scanId, "info", "Exploring app UI interactively...");

      const exploredUrls = new Set<string>();
      exploredUrls.add(page.url());
      let exploreStep = 0;

      // Phase 1: Sidebar/nav exploration
      await emitEvent(repo, scanId, "info", "Phase 1: Exploring sidebar & navigation...");
      const startUrl = page.url();
      const navElements = await getClickableElements(page);
      const navItems = navElements.filter((e) => e.tag === "nav");
      await emitEvent(repo, scanId, "info", `Found ${navItems.length} nav items to explore`);

      for (const navItem of navItems) {
        try {
          const loc = locator(page, navItem.selector);
          if (!(await loc.isVisible({ timeout: 1000 }))) continue;

          const beforeUrl = page.url();
          await loc.click();
          await waitForTimeout(1500);
          await waitForNetworkIdle(page, 5000);

          const hadModal = await dismissModal(page);
          if (hadModal) {
            await emitEvent(repo, scanId, "info", `Dismissed modal after "${navItem.text.slice(0, 25)}"`);
            await waitForTimeout(500);
          }

          const afterUrl = page.url();
          if (afterUrl !== beforeUrl || !exploredUrls.has(afterUrl)) {
            exploredUrls.add(afterUrl);
            exploreStep++;
            await takeScreenshot(page, scanId, `explore-${String(exploreStep).padStart(2, "0")}`, r2, repo);
            await emitEvent(repo, scanId, "info", `[UI] Click "${navItem.text.slice(0, 30)}" -> ${afterUrl}`);
            if (!toVisit.includes(afterUrl) && !visited.has(afterUrl)) {
              toVisit.unshift(afterUrl);
            }
          }
        } catch {
          /* element stale */
        }
      }

      // Phase 2: Content interaction
      await emitEvent(repo, scanId, "info", "Phase 2: Exploring content & interactive elements...");
      await page.goto(startUrl, { waitUntil: "domcontentloaded", timeout: 10000 }).catch(() => {});
      await waitForNetworkIdle(page, 5000);
      await waitForTimeout(1500);

      const contentElements = await getClickableElements(page);
      const contentItems = contentElements.filter((e) => e.tag !== "nav");
      const interestingLabels =
        /settings|config|admin|manage|org|project|team|member|user|role|permission|billing|security|api|key|integration|webhook|token|profile|account|dashboard|analytics|report/i;
      const sorted = [
        ...contentItems.filter((e) => interestingLabels.test(e.text)),
        ...contentItems.filter((e) => !interestingLabels.test(e.text)),
      ];

      for (const item of sorted.slice(0, 15)) {
        try {
          const loc = locator(page, item.selector);
          if (!(await loc.isVisible({ timeout: 1000 }))) continue;

          const beforeUrl = page.url();
          await loc.click();
          await waitForTimeout(1500);
          await waitForNetworkIdle(page, 5000);

          await dismissModal(page);

          const afterUrl = page.url();
          if (afterUrl !== beforeUrl && !exploredUrls.has(afterUrl)) {
            exploredUrls.add(afterUrl);
            exploreStep++;
            await takeScreenshot(page, scanId, `explore-${String(exploreStep).padStart(2, "0")}`, r2, repo);
            await emitEvent(repo, scanId, "info", `[UI] Click "${item.text.slice(0, 30)}" -> ${afterUrl}`);

            const newLinks = await page.evaluate(() => {
              const origin = window.location.origin;
              const links: string[] = [];
              document.querySelectorAll("a[href]").forEach((a) => {
                try {
                  const url = new URL(a.getAttribute("href") || "", window.location.href);
                  if (url.origin === origin) links.push(url.href);
                } catch {}
              });
              return links;
            });
            for (const l of newLinks) {
              if (!visited.has(l) && !toVisit.includes(l)) toVisit.unshift(l);
            }
          }

          // Go back if navigated away
          if (page.url() !== startUrl) {
            await page.goBack().catch(() => {});
            await waitForTimeout(1000);
            await waitForNetworkIdle(page, 5000);
            if (page.url() !== startUrl && page.url() !== beforeUrl) {
              await page.goto(startUrl, { waitUntil: "domcontentloaded", timeout: 8000 }).catch(() => {});
              await waitForNetworkIdle(page, 5000);
              await waitForTimeout(1000);
            }
          }

          if (page.url().includes("/login") || page.url().includes("/signin")) {
            await emitEvent(repo, scanId, "error", "Session lost during exploration");
            break;
          }
        } catch {
          /* element stale */
        }
      }

      // Phase 3: JS-discovered routes
      if (discoveredJsRoutes.size > 0) {
        const baseOrigin = new URL(page.url()).origin;
        const validRoutes = [...discoveredJsRoutes].filter((r) => {
          try {
            return new URL(r).origin === baseOrigin && !exploredUrls.has(r);
          } catch {
            return false;
          }
        });
        if (validRoutes.length > 0) {
          await emitEvent(repo, scanId, "info", `JS bundles revealed ${validRoutes.length} potential routes`);
          for (const route of validRoutes.slice(0, 10)) {
            if (!visited.has(route) && !toVisit.includes(route)) toVisit.push(route);
          }
        }
      }

      for (const url of exploredUrls) {
        if (!visited.has(url) && !toVisit.includes(url)) toVisit.unshift(url);
      }

      await emitEvent(
        repo,
        scanId,
        "info",
        `Exploration complete: ${exploredUrls.size} pages discovered, ${toVisit.length} in queue`,
      );
    }

    // ─── Main crawl loop ─────────────────────────────────────────────────────

    await repo.updateProgress(scanId, {
      completed: 0,
      total: Math.min(maxPages, toVisit.length),
      currentCheck: "Crawling pages",
    });
    await emitEvent(repo, scanId, "info", `Crawl queue: ${toVisit.length} URLs (max ${maxPages})`);

    while (toVisit.length > 0 && pageCount < maxPages) {
      const currentUrl = toVisit.shift()!;
      if (visited.has(currentUrl)) continue;

      try {
        const urlObj = new URL(currentUrl);
        const ext = urlObj.pathname.split(".").pop()?.toLowerCase() || "";
        if (
          ["png", "jpg", "jpeg", "gif", "svg", "css", "ico", "woff", "woff2", "ttf", "pdf", "zip", "mp4", "webp"].includes(
            ext,
          )
        )
          continue;
        if (ext === "js" && !urlObj.pathname.includes("/api/")) continue;
      } catch {
        continue;
      }

      visited.add(currentUrl);

      try {
        if (page.url() !== currentUrl) {
          await emitEvent(repo, scanId, "info", `Navigating to: ${currentUrl}`);
          await page.goto(currentUrl, { waitUntil: "domcontentloaded", timeout: 15_000 });
          await waitForNetworkIdle(page, 8000);
          await waitForTimeout(1500);
        }

        if (loggedIn && (page.url().includes("/login") || page.url().includes("/signin"))) {
          await emitEvent(repo, scanId, "error", "Session expired - stopping crawl.");
          break;
        }

        await dismissModal(page);

        const screenshotName = `page-${String(pageCount).padStart(2, "0")}`;
        await takeScreenshot(page, scanId, screenshotName, r2, repo);

        pageCount++;
        await repo.updateProgress(scanId, {
          completed: pageCount,
          total: Math.min(maxPages, Math.max(pageCount, toVisit.length + pageCount)),
          currentCheck: `Analyzing: ${await page.title()}`,
        });

        await emitEvent(repo, scanId, "info", `[${pageCount}/${maxPages}] Analyzing: ${page.url()}`);

        // Extract page data
        const pageData = await extractPageData(page);
        pageData.networkRequests = networkRequests.filter((r) => {
          try {
            return r.url.startsWith(new URL(currentUrl).origin);
          } catch {
            return false;
          }
        });
        pageData.consoleLogs = consoleLogs.slice(-20);

        // Run passive security monitor
        await runPassiveMonitor(
          page,
          currentUrl,
          pageData,
          allFindings,
          networkRequests,
          responseHeaders,
          scanId,
          repo,
        );

        // Save findings so far
        await repo.updateSummary(scanId, computeSummary(allFindings));

        // Skip AI for API/JS endpoints
        const isApiUrl =
          currentUrl.includes("/api/") || currentUrl.includes("/graphql") || currentUrl.includes("/rest/");
        const isJsUrl = currentUrl.endsWith(".js");
        if (isApiUrl || isJsUrl) {
          await emitEvent(repo, scanId, "info", `Skipping AI for ${isApiUrl ? "API" : "JS"} endpoint`);
          for (const link of pageData.links.filter((l) => !visited.has(l) && !toVisit.includes(l))) {
            toVisit.push(link);
          }
          continue;
        }

        // AI Analysis
        await emitEvent(repo, scanId, "check_start", `AI analyzing: ${pageData.title}`);
        const aiResult = await analyzePageWithAi({ ...pageData, pageTitle: pageData.title });

        if (aiResult.summary) {
          await emitEvent(repo, scanId, "info", `AI: ${aiResult.summary}`);
        }

        // Convert AI findings
        for (const vuln of aiResult.vulnerabilities) {
          const normalizedTitle = vuln.title.toLowerCase().trim();
          const isDupe = allFindings.some((f) => {
            const existing = f.title.toLowerCase().trim();
            return existing === normalizedTitle || existing.includes(normalizedTitle) || normalizedTitle.includes(existing);
          });
          if (isDupe) continue;
          const finding = makeFinding({
            severity: vuln.severity,
            category: vuln.type,
            title: vuln.title,
            description: vuln.description,
            evidence: vuln.evidence,
            remediation: vuln.remediation,
            cwe_id: vuln.cwe_id,
          });
          allFindings.push(finding);
          await emitEvent(repo, scanId, "finding", `[${vuln.severity}] ${vuln.title}`, {
            severity: vuln.severity,
            findingId: finding.id,
          });
        }

        // Execute AI-suggested actions
        if (aiResult.actions?.length > 0) {
          await emitEvent(repo, scanId, "info", `AI prescribed ${aiResult.actions.length} tests`);
          for (const action of aiResult.actions.slice(0, 5)) {
            try {
              const actionResult = await executeAiAction(page, action, currentUrl, scanId, repo);
              if (actionResult) {
                const normalizedTitle = actionResult.title.toLowerCase().trim();
                const isDupe = allFindings.some((f) => {
                  const existing = f.title.toLowerCase().trim();
                  return (
                    existing === normalizedTitle ||
                    existing.includes(normalizedTitle) ||
                    normalizedTitle.includes(existing)
                  );
                });
                if (!isDupe) {
                  const finding = makeFinding(actionResult);
                  allFindings.push(finding);
                  await emitEvent(
                    repo,
                    scanId,
                    "finding",
                    `[${actionResult.severity}] ${actionResult.title} (AI-verified)`,
                    { severity: actionResult.severity, findingId: finding.id },
                  );
                }
              }
            } catch (err) {
              await emitEvent(
                repo,
                scanId,
                "info",
                `Action ${action.type} failed: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }
        }

        // Save findings after each page
        if (allFindings.length > 0) {
          await repo.updateSummary(scanId, computeSummary(allFindings));
        }

        await emitEvent(
          repo,
          scanId,
          "check_complete",
          `Page ${pageCount} done: ${aiResult.vulnerabilities.length} issues`,
          { page: currentUrl, findingsCount: aiResult.vulnerabilities.length, tokensUsed: aiResult.tokensUsed },
        );

        // AI navigation suggestion every 2 pages
        if (pageCount < maxPages && pageCount % 2 === 0) {
          const navSuggestion = await getAiNavigationSuggestion({
            url: currentUrl,
            visitedUrls: [...visited],
            availableLinks: pageData.links.filter((l) => !visited.has(l)),
            forms: pageData.forms,
            pageTitle: pageData.title,
          });

          for (const action of navSuggestion.nextActions) {
            if (action.type === "navigate" && !visited.has(action.target)) {
              toVisit.unshift(action.target);
              await emitEvent(repo, scanId, "info", `AI suggests: ${action.target} (${action.reason})`);
            }
          }
        }

        // Interactive exploration on current page
        if (loggedIn && pageCount < maxPages) {
          const interactiveItems = await page
            .evaluate(() => {
              const results: Array<{ text: string }> = [];
              const seen = new Set<string>();
              document
                .querySelectorAll(
                  "a[href], button:not([disabled]), [role='button'], [role='tab'], [role='menuitem']",
                )
                .forEach((el) => {
                  const text = (el.textContent || "").trim();
                  if (!text || text.length > 40 || text.length < 2 || seen.has(text)) return;
                  if (el.tagName === "A") {
                    const href = el.getAttribute("href") || "";
                    if (href.startsWith("http") && !href.includes(window.location.hostname)) return;
                    if (href === "#" || href === "" || href.startsWith("mailto:") || href.startsWith("tel:")) return;
                  }
                  const rect = el.getBoundingClientRect();
                  if (rect.width === 0 || rect.height === 0 || rect.top > window.innerHeight) return;
                  seen.add(text);
                  results.push({ text });
                });
              return results.slice(0, 5);
            })
            .catch(() => []);

          for (const item of interactiveItems) {
            try {
              const beforeUrl = page.url();
              const clicked = await clickByExactText(page, item.text);
              if (!clicked) continue;
              await waitForTimeout(1000);
              await waitForNetworkIdle(page, 3000);
              await dismissModal(page);
              const afterUrl = page.url();
              if (afterUrl !== beforeUrl && !visited.has(afterUrl) && !toVisit.includes(afterUrl)) {
                toVisit.unshift(afterUrl);
                await emitEvent(repo, scanId, "info", `[UI] "${item.text.slice(0, 25)}" -> ${afterUrl}`);
              }
              if (afterUrl !== currentUrl) {
                await page.goto(currentUrl, { waitUntil: "domcontentloaded", timeout: 8000 }).catch(() => {});
                await waitForNetworkIdle(page, 3000);
              }
            } catch {
              /* skip */
            }
          }
        }

        // Add discovered links
        const newLinks = pageData.links.filter((l) => !visited.has(l) && !toVisit.includes(l));
        const publicPaths = [
          "/pricing",
          "/features",
          "/blog",
          "/about",
          "/contact",
          "/changelog",
          "/docs",
          "/privacy",
          "/terms",
          "/login",
          "/register",
        ];
        const internal = newLinks.filter((l) => {
          try {
            const p = new URL(l).pathname.toLowerCase();
            return !publicPaths.some((pp) => p.startsWith(pp)) && p !== "/";
          } catch {
            return false;
          }
        });
        for (const link of internal) toVisit.unshift(link);
      } catch (err) {
        await emitEvent(
          repo,
          scanId,
          "error",
          `Error on ${currentUrl}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    // ─── Access Control Testing ──────────────────────────────────────────────

    if (loggedIn && visited.size > 0) {
      await emitEvent(repo, scanId, "info", "Testing access control with unauthenticated requests...");

      const routesToTest = [...visited].filter((url) => {
        try {
          const path = new URL(url).pathname.toLowerCase();
          if (
            /^\/(pricing|features|blog|about|contact|login|register|signup|signin|sign-in|terms|privacy|docs|changelog|auth)\b/.test(
              path,
            )
          )
            return false;
          return path !== "/" && path !== "";
        } catch {
          return false;
        }
      });

      // Save current cookies, clear them, test, restore
      const savedCookies = await getCookies(page);
      let privEscFound = 0;

      for (const testUrl of routesToTest.slice(0, 10)) {
        if (privEscFound >= 5) break;
        try {
          // Use fetch without credentials to avoid disrupting the main page
          const result = await page.evaluate(async (url: string) => {
            try {
              const r = await fetch(url, { credentials: "omit" });
              const text = await r.text();
              return {
                status: r.status,
                bodyLength: text.length,
                hasLogin: /log\s*in|sign\s*in|enter your|email.*password/i.test(text),
                hasUnauth: /unauthorized|forbidden|access denied|401|403/i.test(text),
                bodyPreview: text.slice(0, 200),
              };
            } catch {
              return { status: 0, bodyLength: 0, hasLogin: false, hasUnauth: false, bodyPreview: "" };
            }
          }, testUrl);

          const parsedUrl = new URL(testUrl);

          if (
            result.status === 200 &&
            result.bodyLength > 1000 &&
            !result.hasLogin &&
            !result.hasUnauth
          ) {
            privEscFound++;
            const finding = makeFinding({
              severity: "HIGH",
              category: "Broken Access Control",
              title: `Route accessible without authentication: ${parsedUrl.pathname}`,
              description: `The route ${parsedUrl.pathname} returned content (${result.bodyLength} chars) without authentication.`,
              evidence: `GET ${testUrl} -> HTTP ${result.status}, body: ${result.bodyPreview}...`,
              remediation: "Implement server-side authentication checks on all protected routes.",
              cwe_id: "CWE-306",
            });
            if (!allFindings.some((f) => f.title.includes(parsedUrl.pathname))) {
              allFindings.push(finding);
              await emitEvent(repo, scanId, "finding", `[HIGH] ${parsedUrl.pathname} accessible without auth`, {
                severity: "HIGH",
                findingId: finding.id,
              });
            }
          }

          await emitEvent(
            repo,
            scanId,
            "info",
            `Access test ${parsedUrl.pathname}: ${result.hasLogin || result.hasUnauth ? "protected" : result.bodyLength > 1000 ? "EXPOSED" : "protected"}`,
          );
        } catch {}
      }

      await emitEvent(repo, scanId, "info", `Access control testing complete - ${privEscFound} issues found`);
    }

    // Final screenshot
    await takeScreenshot(page, scanId, "99-final", r2, repo);

    // Close browser
    await browser.close().catch(() => {});
    browser = null;

    // Sort findings by severity
    const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    allFindings.sort((a, b) => (severityOrder[a.severity] ?? 5) - (severityOrder[b.severity] ?? 5));

    // Save all findings to DB
    if (allFindings.length > 0) {
      await repo.addFindings(scanId, allFindings);
    }

    await emitEvent(
      repo,
      scanId,
      "scan_complete",
      `Browser scan complete: ${allFindings.length} findings across ${pageCount} pages`,
      { totalFindings: allFindings.length },
    );

    return allFindings;
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    console.error(`[BrowserScan] Scan ${scanId} failed: ${errorMsg}`);
    await emitEvent(repo, scanId, "error", `Scan failed: ${errorMsg}`);
    throw err;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}

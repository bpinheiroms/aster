/**
 * Playwright -> Puppeteer compatibility layer.
 * Provides Playwright-like locator/fill/isVisible patterns on top of Puppeteer's API.
 * This lets us keep the browser scan logic nearly identical after migration.
 */
import type puppeteer from "@cloudflare/puppeteer";

export type Browser = Awaited<ReturnType<typeof puppeteer.launch>>;
export type Page = Awaited<ReturnType<Browser["newPage"]>>;

export interface LocatorLike {
  first(): LocatorLike;
  isVisible(opts?: { timeout?: number }): Promise<boolean>;
  fill(value: string): Promise<void>;
  click(): Promise<void>;
  press(key: string): Promise<void>;
}

/**
 * Mimics Playwright's page.locator(selector) API using Puppeteer primitives.
 */
export function locator(page: Page, selector: string): LocatorLike {
  return {
    first() {
      return this;
    },
    async isVisible(opts?: { timeout?: number }): Promise<boolean> {
      try {
        await page.waitForSelector(selector, {
          visible: true,
          timeout: opts?.timeout ?? 1500,
        });
        return true;
      } catch {
        return false;
      }
    },
    async fill(value: string) {
      try {
        const el = await page.waitForSelector(selector, {
          visible: true,
          timeout: 3000,
        });
        if (el) {
          await el.click({ clickCount: 3 });
          await page.keyboard.press("Backspace");
          await el.type(value, { delay: 10 });
        }
      } catch {
        // Element not found or not interactable
      }
    },
    async click() {
      try {
        const el = await page.waitForSelector(selector, {
          visible: true,
          timeout: 3000,
        });
        if (el) await el.click();
      } catch {
        // Element not found
      }
    },
    async press(key: string) {
      try {
        const el = await page.waitForSelector(selector, {
          visible: true,
          timeout: 3000,
        });
        if (el) await el.press(key);
      } catch {
        // Element not found
      }
    },
  };
}

/**
 * Puppeteer doesn't have page.waitForTimeout -- use setTimeout.
 */
export function waitForTimeout(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Puppeteer equivalent of Playwright's page.waitForLoadState("networkidle").
 */
export async function waitForNetworkIdle(page: Page, timeout = 5000): Promise<void> {
  try {
    await page.waitForNetworkIdle({ idleTime: 500, timeout });
  } catch {
    // Timeout is OK -- some pages never fully idle
  }
}

/**
 * Get cookies from Puppeteer page (Playwright uses page.context().cookies()).
 */
export async function getCookies(page: Page) {
  return page.cookies();
}

/**
 * Puppeteer equivalent of Playwright's context.addInitScript().
 */
export async function addInitScript(page: Page, fn: () => void) {
  await page.evaluateOnNewDocument(fn);
}

// ─── Extended helpers for browser-cf.ts ──────────────────────────────────────

/**
 * Find the first visible element from a list of CSS selectors.
 */
export async function findVisible(
  page: Page,
  selectors: string[],
  timeout = 1500,
): Promise<LocatorLike | null> {
  for (const sel of selectors) {
    const loc = locator(page, sel);
    if (await loc.isVisible({ timeout })) return loc;
  }
  return null;
}

/**
 * Click the first visible element matching a text pattern.
 * Replaces Playwright's :text-matches() and :has-text() pseudo-selectors.
 */
export async function clickByTextMatch(
  page: Page,
  pattern: string,
  tagFilter = "button, a, [role='button']",
): Promise<boolean> {
  return page.evaluate(
    (p: string, tags: string) => {
      const re = new RegExp(p, "i");
      for (const el of document.querySelectorAll(tags)) {
        if (re.test(el.textContent || "")) {
          const rect = el.getBoundingClientRect();
          if (rect.width > 0 && rect.height > 0) {
            (el as HTMLElement).click();
            return true;
          }
        }
      }
      return false;
    },
    pattern,
    tagFilter,
  );
}

/**
 * Check if any element matching a text pattern is visible.
 */
export async function isTextMatchVisible(
  page: Page,
  pattern: string,
  tagFilter = "button, a, [role='button']",
  timeout = 1500,
): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const found = await page.evaluate(
      (p: string, tags: string) => {
        const re = new RegExp(p, "i");
        for (const el of document.querySelectorAll(tags)) {
          if (re.test(el.textContent || "")) {
            const rect = el.getBoundingClientRect();
            if (rect.width > 0 && rect.height > 0) return true;
          }
        }
        return false;
      },
      pattern,
      tagFilter,
    );
    if (found) return true;
    await waitForTimeout(200);
  }
  return false;
}

/**
 * Click an element by exact text content.
 * Replaces Playwright's text="..." locator.
 */
export async function clickByExactText(
  page: Page,
  text: string,
  tagFilter = "a, button, [role='button'], [role='tab'], [role='menuitem']",
): Promise<boolean> {
  return page.evaluate(
    (t: string, tags: string) => {
      for (const el of document.querySelectorAll(tags)) {
        if ((el.textContent || "").trim() === t) {
          const rect = el.getBoundingClientRect();
          if (rect.width > 0 && rect.height > 0) {
            (el as HTMLElement).click();
            return true;
          }
        }
      }
      return false;
    },
    text,
    tagFilter,
  );
}

/**
 * Clear an input field and type a new value via ElementHandle.
 * Replaces Playwright's el.fill() for raw Puppeteer ElementHandle.
 */
export async function clearAndType(page: Page, el: any, value: string): Promise<void> {
  await el.click({ clickCount: 3 });
  await page.keyboard.press("Backspace");
  if (value) {
    await el.type(value, { delay: 10 });
  }
}

/**
 * Get an element's attribute value via evaluate.
 * In Puppeteer, ElementHandle doesn't have getAttribute directly.
 */
export async function getAttr(el: any, attr: string): Promise<string | null> {
  return el.evaluate((e: Element, a: string) => e.getAttribute(a), attr);
}

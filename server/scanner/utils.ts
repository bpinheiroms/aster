import type { Finding } from "./types";

export const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";

export const REQUEST_TIMEOUT = 10_000;

export function makeFinding(
  partial: Omit<Finding, "id"> & { id?: string }
): Finding {
  return {
    id: partial.id ?? crypto.randomUUID(),
    severity: partial.severity,
    category: partial.category,
    title: partial.title,
    description: partial.description,
    evidence: partial.evidence,
    remediation: partial.remediation,
    cwe_id: partial.cwe_id,
  };
}

export async function safeFetch(
  url: string,
  init?: RequestInit
): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
  try {
    const resp = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        ...((init?.headers as Record<string, string>) ?? {}),
      },
      redirect: init?.redirect ?? "follow",
    });
    return resp;
  } finally {
    clearTimeout(timeout);
  }
}

export function extractDomain(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/** Extract all links with query parameters from HTML */
export function extractLinksWithParams(html: string, baseUrl: string): string[] {
  const urls = new Set<string>();
  const hrefRegex = /href=["']([^"']+\?[^"']+)["']/gi;
  const srcRegex = /src=["']([^"']+\?[^"']+)["']/gi;
  const actionRegex = /action=["']([^"']+\?[^"']+)["']/gi;

  for (const regex of [hrefRegex, srcRegex, actionRegex]) {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(html)) !== null) {
      try {
        const resolved = new URL(match[1], baseUrl).href;
        // Only include same-origin URLs
        if (new URL(resolved).origin === new URL(baseUrl).origin) {
          urls.add(resolved);
        }
      } catch {
        // Invalid URL, skip
      }
    }
  }
  return Array.from(urls);
}

/** Extract form details from HTML */
export interface FormInfo {
  action: string;
  method: string;
  inputs: { name: string; type: string; value: string }[];
  html: string;
}

export function extractForms(html: string, baseUrl: string): FormInfo[] {
  const forms: FormInfo[] = [];
  const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
  let match: RegExpExecArray | null;

  while ((match = formRegex.exec(html)) !== null) {
    const formTag = match[0];
    const formContent = match[1];

    const actionMatch = formTag.match(/action=["']([^"']*)["']/i);
    const methodMatch = formTag.match(/method=["']([^"']*)["']/i);

    let action = actionMatch ? actionMatch[1] : "";
    try {
      action = new URL(action, baseUrl).href;
    } catch {
      action = baseUrl;
    }

    const method = (methodMatch ? methodMatch[1] : "GET").toUpperCase();

    const inputs: { name: string; type: string; value: string }[] = [];
    const inputRegex = /<input[^>]*>/gi;
    let inputMatch: RegExpExecArray | null;
    while ((inputMatch = inputRegex.exec(formContent)) !== null) {
      const tag = inputMatch[0];
      const nameM = tag.match(/name=["']([^"']*)["']/i);
      const typeM = tag.match(/type=["']([^"']*)["']/i);
      const valueM = tag.match(/value=["']([^"']*)["']/i);
      if (nameM) {
        inputs.push({
          name: nameM[1],
          type: typeM ? typeM[1].toLowerCase() : "text",
          value: valueM ? valueM[1] : "",
        });
      }
    }

    // Also check for textareas and selects
    const textareaRegex = /<textarea[^>]*name=["']([^"']*)["'][^>]*>/gi;
    let taMatch: RegExpExecArray | null;
    while ((taMatch = textareaRegex.exec(formContent)) !== null) {
      inputs.push({ name: taMatch[1], type: "textarea", value: "" });
    }

    forms.push({ action, method, inputs, html: formTag });
  }
  return forms;
}

/** Run async tasks with concurrency limit */
export async function runWithConcurrency<T>(
  tasks: (() => Promise<T>)[],
  limit: number
): Promise<PromiseSettledResult<T>[]> {
  const results: PromiseSettledResult<T>[] = new Array(tasks.length);
  let index = 0;

  async function worker() {
    while (index < tasks.length) {
      const i = index++;
      try {
        results[i] = { status: "fulfilled", value: await tasks[i]() };
      } catch (reason: any) {
        results[i] = { status: "rejected", reason };
      }
    }
  }

  const workers = Array.from({ length: Math.min(limit, tasks.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

// Framework-internal params that should NOT be tested for injection
export const IGNORED_PARAMS = new Set([
  'dpl', '__nextLocale', '__nextDefaultLocale', '_rsc', '_next', '__flight',
  'nxtP', 'nxtS', '__next_f', '_vercel_no_cache', '_vercel_share',
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'msclkid', 'twclid', 'igshid',
  '_ga', '_gl', '_hsenc', '_hsmi', 'mc_cid', 'mc_eid',
]);

export function shouldTestParam(name: string, value: string): boolean {
  if (IGNORED_PARAMS.has(name)) return false;
  if (name.length < 2) return false;
  // Skip param names that look like filenames/assets (e.g., "favicon.1c4298d4.ico")
  if (/\.[a-f0-9]{6,}\.\w+$/i.test(name)) return false;
  if (/\.(js|css|ico|png|jpg|jpeg|gif|svg|woff2?|ttf|eot|map)$/i.test(name)) return false;
  // Skip deployment hashes, UUIDs, etc.
  if (/^[a-f0-9]{16,}$/i.test(value)) return false;
  if (/^[a-f0-9]{8}-[a-f0-9]{4}-/i.test(value)) return false;
  return true;
}

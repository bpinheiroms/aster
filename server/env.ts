/**
 * Cloudflare Worker environment bindings.
 * These are injected by the runtime based on wrangler.toml.
 */
export interface Env {
  // D1 Database
  DB: D1Database;

  // R2 Bucket for screenshots
  SCREENSHOTS: R2Bucket;

  // Queue for scan dispatch
  SCAN_QUEUE: Queue;

  // Durable Object for scan lifecycle
  SCAN_DO: DurableObjectNamespace;

  // Browser Rendering (Puppeteer via CF Browser API)
  BROWSER: Fetcher;

  // Secrets
  OPENROUTER_API_KEY: string;
}

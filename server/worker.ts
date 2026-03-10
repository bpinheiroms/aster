import { Hono } from "hono";
import { cors } from "hono/cors";
import { createDb } from "./db";
import { createScanRepo } from "./db/scan-repository";
import { ScanDurableObject } from "./durable-objects/scan";
import type { Env } from "./env";

// Re-export DO for wrangler
export { ScanDurableObject };

const ANONYMOUS_USER_ID = "anonymous";

type HonoEnv = { Bindings: Env; Variables: { userId: string } };

const app = new Hono<HonoEnv>();

app.use("/*", cors());

// ─── No-auth: set anonymous user for all API routes ─────────────────────────

app.use("/api/*", async (c, next) => {
  c.set("userId", ANONYMOUS_USER_ID);
  await next();
});

// ─── Scan API routes ───────────────────────────────────────────────────────

// POST /api/scan - Start a static scan
app.post("/api/scan", async (c) => {
  const body = await c.req.json<{ url?: string }>();
  const url = body?.url;

  if (!url) return c.json({ error: "Missing 'url' in request body" }, 400);
  try { new URL(url); } catch { return c.json({ error: "Invalid URL" }, 400); }

  const normalizedUrl = url.endsWith("/") ? url.slice(0, -1) : url;
  const id = crypto.randomUUID();
  const userId = c.get("userId");

  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);

  await repo.create({ id, userId, url: normalizedUrl, type: "static" });

  // Dispatch to queue
  await c.env.SCAN_QUEUE.send({
    scanId: id,
    url: normalizedUrl,
    type: "static",
    userId,
  });

  return c.json({ id, status: "pending" });
});

// POST /api/scan/browser - Start a browser scan
app.post("/api/scan/browser", async (c) => {
  const body = await c.req.json<{
    url?: string;
    email?: string;
    password?: string;
    headless?: boolean;
    maxPages?: number;
  }>();

  const url = body?.url;
  if (!url) return c.json({ error: "Missing 'url' in request body" }, 400);
  try { new URL(url); } catch { return c.json({ error: "Invalid URL" }, 400); }

  const normalizedUrl = url.endsWith("/") ? url.slice(0, -1) : url;
  const id = crypto.randomUUID();
  const userId = c.get("userId");

  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);

  await repo.create({
    id,
    userId,
    url: normalizedUrl,
    type: "browser",
    config: {
      email: body.email,
      password: body.password,
      headless: body.headless ?? false,
      maxPages: body.maxPages ?? 15,
    },
  });

  // Dispatch to queue
  await c.env.SCAN_QUEUE.send({
    scanId: id,
    url: normalizedUrl,
    type: "browser",
    userId,
    config: {
      email: body.email,
      password: body.password,
      headless: body.headless ?? false,
      maxPages: body.maxPages ?? 15,
    },
  });

  return c.json({ id, status: "pending", mode: "browser" });
});

// GET /api/scan/:id - Get scan result
app.get("/api/scan/:id", async (c) => {
  const id = c.req.param("id");
  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);
  const scan = await repo.getScan(id);

  if (!scan) return c.json({ error: "Scan not found" }, 404);

  return c.json({ ...scan, locked: false, lockedCount: 0, freeCount: scan.findings.length });
});

// GET /api/scan/:id/events - Get scan events (polling)
app.get("/api/scan/:id/events", async (c) => {
  const id = c.req.param("id");
  const after = c.req.query("after");
  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);

  const scan = await repo.getScan(id);
  if (!scan) return c.json({ error: "Scan not found" }, 404);

  const events = await repo.getEventsAfter(id, after || undefined);
  const checksStatus = await repo.getChecksStatus(id);

  return c.json({
    events,
    progress: scan.progress,
    status: scan.status,
    checksStatus,
  });
});

// POST /api/scan/:id/stop - Stop a running scan
app.post("/api/scan/:id/stop", async (c) => {
  const id = c.req.param("id");
  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);

  const scan = await repo.getScan(id);
  if (!scan) return c.json({ error: "Scan not found" }, 404);

  if (scan.status !== "running" && scan.status !== "pending") {
    return c.json({ error: "Scan is not running" }, 400);
  }

  await repo.updateStatus(id, "failed", {
    error: "Stopped by user",
    completedAt: new Date(),
  });

  return c.json({ id, status: "failed", message: "Scan stopped" });
});

// GET /api/scans - List user's scans
app.get("/api/scans", async (c) => {
  const userId = c.get("userId");
  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);
  const scans = await repo.listScans(userId);
  return c.json(scans);
});

// GET /api/scan/:id/screenshots - List screenshots
app.get("/api/scan/:id/screenshots", async (c) => {
  const id = c.req.param("id");
  const db = createDb(c.env.DB);
  const repo = createScanRepo(db);
  const names = await repo.listScreenshots(id);
  return c.json({ screenshots: names });
});

// GET /api/scan/:id/screenshot/:name - Get screenshot from R2
app.get("/api/scan/:id/screenshot/:name", async (c) => {
  const id = c.req.param("id");
  const name = c.req.param("name").replace(/\.png$/, "");
  const key = `${id}/${name}.png`;

  const object = await c.env.SCREENSHOTS.get(key);
  if (!object) return c.text("Screenshot not found", 404);

  return new Response(object.body, {
    headers: {
      "Content-Type": "image/png",
      "Cache-Control": "public, max-age=86400",
    },
  });
});

// ─── Queue consumer ────────────────────────────────────────────────────────

export default {
  fetch: app.fetch,

  async queue(batch: MessageBatch<any>, env: Env) {
    for (const msg of batch.messages) {
      const { scanId, type } = msg.body;

      // Route to Durable Object for scan execution
      const doId = env.SCAN_DO.idFromName(scanId);
      const stub = env.SCAN_DO.get(doId);

      try {
        await stub.fetch(
          new Request("https://do/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(msg.body),
          })
        );
        msg.ack();
      } catch (err) {
        console.error(`Queue: scan ${scanId} failed:`, err);
        msg.retry();
      }
    }
  },
};

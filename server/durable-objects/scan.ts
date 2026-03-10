import { DurableObject } from "cloudflare:workers";
import { createDb } from "../db";
import { createScanRepo, type ScanRepo } from "../db/scan-repository";
import type { Env } from "../env";
import type { ScanResult, Finding, ScanEvent, CheckResult } from "../scanner/types";
import { ALL_CHECKS, computeSummary } from "../scanner/checks-registry";
import { setApiKey } from "../scanner/ai-analyzer";
import { runBrowserScan, type BrowserScanOptions } from "../scanner/browser-cf";

/**
 * Durable Object that manages the lifecycle of a single scan.
 *
 * The Queue consumer dispatches to this DO, which then runs all
 * security checks against the target URL. For browser scans,
 * it uses the Browser Rendering API (@cloudflare/puppeteer).
 *
 * Each scan gets its own DO instance (keyed by scanId).
 */
export class ScanDurableObject extends DurableObject<Env> {
  private repo!: ScanRepo;
  private eventBuffer: ScanEvent[] = [];

  private getRepo(): ScanRepo {
    if (!this.repo) {
      const db = createDb(this.env.DB);
      this.repo = createScanRepo(db);
    }
    return this.repo;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/run" && request.method === "POST") {
      const body = (await request.json()) as {
        scanId: string;
        url: string;
        type: string;
        userId: string;
        config?: any;
      };

      // Run scan in the DO context
      this.ctx.waitUntil(this.executeScan(body));

      return new Response(JSON.stringify({ status: "started" }), {
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("Not found", { status: 404 });
  }

  private async executeScan(job: {
    scanId: string;
    url: string;
    type: string;
    userId: string;
    config?: any;
  }) {
    const repo = this.getRepo();
    const { scanId, url, type } = job;

    // Set AI API key from env binding
    if (this.env.OPENROUTER_API_KEY) {
      setApiKey(this.env.OPENROUTER_API_KEY);
    }

    try {
      if (type === "browser") {
        await this.runBrowserScanWithStaticChecks(scanId, url, job.config);
        return;
      }

      // Static scan — run all HTTP-based checks
      await this.runStaticScan(scanId, url);
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      console.error(`[ScanDO] Scan ${scanId} failed: ${errorMsg}`);
      await repo.updateStatus(scanId, "failed", {
        error: errorMsg,
        completedAt: new Date(),
      });
    }
  }

  /**
   * Run a browser scan followed by static checks, merging all findings.
   */
  private async runBrowserScanWithStaticChecks(
    scanId: string,
    url: string,
    config?: any,
  ) {
    const repo = this.getRepo();
    const startTime = Date.now();

    const options: BrowserScanOptions = {
      url,
      credentials:
        config?.email && config?.password
          ? { email: config.email, password: config.password }
          : undefined,
      maxPages: config?.maxPages ?? 15,
    };

    // Phase 1: Browser scan
    const browserFindings = await runBrowserScan(scanId, options, this.env, repo);

    // Phase 2: Static checks
    this.bufferEvent(scanId, "info", "Running static security checks...");

    const checks = ALL_CHECKS;
    const existingTitles = new Set(browserFindings.map((f) => f.title));
    const staticFindings: Finding[] = [];
    let completed = 0;

    const batchSize = 8;
    for (let i = 0; i < checks.length; i += batchSize) {
      const batch = checks.slice(i, i + batchSize);

      await Promise.allSettled(
        batch.map(async (check) => {
          const checkStart = Date.now();
          try {
            const findings = await check.fn(url);
            const duration = Date.now() - checkStart;

            const newFindings = findings.filter((f) => !existingTitles.has(f.title));
            if (newFindings.length > 0) {
              staticFindings.push(...newFindings);
              for (const f of newFindings) {
                existingTitles.add(f.title);
                this.bufferEvent(scanId, "finding", `[${f.severity}] ${f.title}`, {
                  checkName: check.name,
                  severity: f.severity,
                  findingId: f.id,
                });
              }
            }

            this.bufferEvent(
              scanId,
              "check_complete",
              `${check.name}: ${newFindings.length} new findings (${duration}ms)`,
              { checkName: check.name, findingsCount: newFindings.length, durationMs: duration },
            );
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            this.bufferEvent(scanId, "error", `${check.name}: ${errMsg}`, {
              checkName: check.name,
              error: errMsg,
            });
          }

          completed++;
        }),
      );

      // Flush once per batch
      await repo.updateProgress(scanId, {
        completed,
        total: checks.length,
        currentCheck: batch[batch.length - 1].name,
      });
      await this.flushEvents();
    }

    // Bulk persist static findings
    if (staticFindings.length > 0) {
      await repo.addFindings(scanId, staticFindings);
    }

    // Final summary
    const allFindings = [...browserFindings, ...staticFindings];
    allFindings.sort((a, b) => {
      const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
    });

    const totalDuration = Date.now() - startTime;
    const summary = computeSummary(allFindings);

    await repo.updateStatus(scanId, "completed", {
      completedAt: new Date(),
      durationMs: totalDuration,
      summary,
      progress: { completed: checks.length, total: checks.length },
    });

    this.bufferEvent(
      scanId,
      "scan_complete",
      `Scan completed: ${allFindings.length} findings in ${(totalDuration / 1000).toFixed(1)}s (${browserFindings.length} browser + ${staticFindings.length} static)`,
      { totalFindings: allFindings.length, durationMs: totalDuration },
    );
    await this.flushEvents();
  }

  private async runStaticScan(scanId: string, url: string) {
    const repo = this.getRepo();
    const checks = ALL_CHECKS;

    // Mark as running (1 DB write)
    await repo.updateStatus(scanId, "running", {
      progress: { completed: 0, total: checks.length },
    });

    this.bufferEvent(scanId, "scan_start", `Starting security scan on ${url}`, {
      totalChecks: checks.length,
    });

    const startTime = Date.now();
    const allFindings: Finding[] = [];
    const checkResults: { name: string; category: string; status: string; durationMs: number; findingsCount: number; error?: string }[] = [];
    let completed = 0;

    // Run checks in parallel (batches of 8)
    const batchSize = 8;
    for (let i = 0; i < checks.length; i += batchSize) {
      const batch = checks.slice(i, i + batchSize);

      await Promise.allSettled(
        batch.map(async (check) => {
          const checkStart = Date.now();
          try {
            const findings = await check.fn(url);
            const duration = Date.now() - checkStart;

            if (findings.length > 0) {
              allFindings.push(...findings);
              for (const f of findings) {
                this.bufferEvent(scanId, "finding", `[${f.severity}] ${f.title}`, {
                  checkName: check.name,
                  severity: f.severity,
                  findingId: f.id,
                });
              }
            }

            checkResults.push({
              name: check.name,
              category: check.category,
              status: findings.length > 0 ? "failed" : "passed",
              durationMs: duration,
              findingsCount: findings.length,
            });

            this.bufferEvent(
              scanId,
              "check_complete",
              `${check.name}: ${findings.length} findings (${duration}ms)`,
              { checkName: check.name, findingsCount: findings.length, durationMs: duration },
            );
          } catch (err) {
            const duration = Date.now() - checkStart;
            const errMsg = err instanceof Error ? err.message : String(err);

            checkResults.push({
              name: check.name,
              category: check.category,
              status: "error",
              durationMs: duration,
              findingsCount: 0,
              error: errMsg,
            });

            this.bufferEvent(scanId, "error", `${check.name}: ${errMsg}`, {
              checkName: check.name,
              error: errMsg,
            });
          }

          completed++;
        }),
      );

      // Flush once per batch: progress + events (2 DB writes per batch instead of ~40)
      await repo.updateProgress(scanId, {
        completed,
        total: checks.length,
        currentCheck: batch[batch.length - 1].name,
      });
      await this.flushEvents();
    }

    // Bulk persist: findings + checks + final status (3 DB writes)
    if (allFindings.length > 0) {
      await repo.addFindings(scanId, allFindings);
    }

    await repo.bulkInsertChecks(scanId, checkResults);

    const totalDuration = Date.now() - startTime;

    allFindings.sort((a, b) => {
      const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
    });

    const summary = computeSummary(allFindings);

    await repo.updateStatus(scanId, "completed", {
      completedAt: new Date(),
      durationMs: totalDuration,
      summary,
      progress: { completed: checks.length, total: checks.length },
    });

    this.bufferEvent(
      scanId,
      "scan_complete",
      `Scan completed: ${allFindings.length} findings in ${(totalDuration / 1000).toFixed(1)}s`,
      { totalFindings: allFindings.length, durationMs: totalDuration },
    );
    await this.flushEvents();
  }

  private currentScanId?: string;

  private bufferEvent(
    scanId: string,
    type: ScanEvent["type"],
    message: string,
    data?: Record<string, any>,
  ) {
    this.currentScanId = scanId;
    this.eventBuffer.push({
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      type,
      message,
      data,
    });
  }

  private async flushEvents() {
    if (this.eventBuffer.length === 0 || !this.currentScanId) return;
    const repo = this.getRepo();
    const events = this.eventBuffer.splice(0);
    await repo.addEvents(this.currentScanId, events);
  }
}

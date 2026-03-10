import { eq, desc, gt, and } from "drizzle-orm";
import type { DB } from "./index";
import {
  scans,
  findings,
  scanChecks,
  scanEvents,
  screenshots,
} from "./schema";
import type {
  ScanResult,
  Finding,
  CheckResult,
  ScanEvent,
} from "../scanner/types";

type ScanSummary = ScanResult["summary"];

interface CreateScanInput {
  id: string;
  userId: string;
  url: string;
  type: "static" | "browser";
  config?: Record<string, any>;
}

/**
 * Creates a scan repository bound to a specific D1 database instance.
 * Each request gets its own repo via env.DB.
 */
export function createScanRepo(db: DB) {
  return {
    async create(input: CreateScanInput) {
      await db.insert(scans).values({
        id: input.id,
        userId: input.userId,
        url: input.url,
        type: input.type,
        status: "pending",
        summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
        config: input.config ?? null,
      });
      return { id: input.id, status: "pending" };
    },

    async getScan(id: string): Promise<ScanResult | null> {
      const scan = await db.query.scans.findFirst({
        where: eq(scans.id, id),
      });
      if (!scan) return null;

      const [scanFindings, checks, events] = await Promise.all([
        db.select().from(findings).where(eq(findings.scanId, id)).orderBy(findings.createdAt),
        db.select().from(scanChecks).where(eq(scanChecks.scanId, id)),
        db.select().from(scanEvents).where(eq(scanEvents.scanId, id)).orderBy(scanEvents.timestamp),
      ]);

      return {
        id: scan.id,
        url: scan.url,
        status: scan.status as ScanResult["status"],
        startedAt: scan.startedAt.toISOString(),
        completedAt: scan.completedAt?.toISOString(),
        durationMs: scan.durationMs ?? undefined,
        findings: scanFindings.map((f) => ({
          id: f.id,
          severity: f.severity as Finding["severity"],
          category: f.category,
          title: f.title,
          description: f.description,
          evidence: f.evidence,
          remediation: f.remediation,
          cwe_id: f.cweId,
        })),
        summary: scan.summary,
        checks: checks.map((c) => ({
          name: c.name,
          category: c.category,
          status: c.status as CheckResult["status"],
          durationMs: c.durationMs ?? 0,
          findingsCount: c.findingsCount ?? 0,
          error: c.error ?? undefined,
        })),
        events: events.map((e) => ({
          id: e.id,
          type: e.type as ScanEvent["type"],
          message: e.message,
          timestamp: e.timestamp.toISOString(),
          data: e.data ?? undefined,
        })),
        progress: scan.progress ?? undefined,
        error: scan.error ?? undefined,
      };
    },

    async updateStatus(
      id: string,
      status: string,
      extras?: {
        error?: string;
        completedAt?: Date;
        durationMs?: number;
        summary?: ScanSummary;
        progress?: ScanResult["progress"];
      }
    ) {
      await db
        .update(scans)
        .set({
          status,
          ...(extras?.error !== undefined && { error: extras.error }),
          ...(extras?.completedAt && { completedAt: extras.completedAt }),
          ...(extras?.durationMs !== undefined && { durationMs: extras.durationMs }),
          ...(extras?.summary && { summary: extras.summary }),
          ...(extras?.progress && { progress: extras.progress }),
        })
        .where(eq(scans.id, id));
    },

    async updateProgress(id: string, progress: ScanResult["progress"]) {
      await db.update(scans).set({ progress }).where(eq(scans.id, id));
    },

    async updateSummary(id: string, summary: ScanSummary) {
      await db.update(scans).set({ summary }).where(eq(scans.id, id));
    },

    async addFinding(scanId: string, finding: Finding) {
      await db.insert(findings).values({
        id: finding.id,
        scanId,
        severity: finding.severity,
        category: finding.category,
        title: finding.title,
        description: finding.description,
        evidence: finding.evidence,
        remediation: finding.remediation,
        cweId: finding.cwe_id,
      });
    },

    async addFindings(scanId: string, items: Finding[]) {
      if (items.length === 0) return;
      // D1 has ~100 binding limit per query; 9 columns per finding → batch of 10
      const batchSize = 10;
      for (let i = 0; i < items.length; i += batchSize) {
        const chunk = items.slice(i, i + batchSize);
        await db.insert(findings).values(
          chunk.map((f) => ({
            id: f.id,
            scanId,
            severity: f.severity,
            category: f.category,
            title: f.title,
            description: f.description,
            evidence: f.evidence,
            remediation: f.remediation,
            cweId: f.cwe_id,
          }))
        );
      }
    },

    async addEvent(scanId: string, event: ScanEvent) {
      await db.insert(scanEvents).values({
        id: event.id,
        scanId,
        type: event.type,
        message: event.message,
        data: event.data ?? null,
        timestamp: new Date(event.timestamp),
      });
    },

    async addEvents(scanId: string, events: ScanEvent[]) {
      if (events.length === 0) return;
      // D1 has ~100 binding limit; 6 columns per event → batch of 16
      const chunks = [];
      for (let i = 0; i < events.length; i += 16) {
        chunks.push(events.slice(i, i + 16));
      }
      for (const chunk of chunks) {
        await db.insert(scanEvents).values(
          chunk.map((e) => ({
            id: e.id,
            scanId,
            type: e.type,
            message: e.message,
            data: e.data ?? null,
            timestamp: new Date(e.timestamp),
          }))
        );
      }
    },

    async getEventsAfter(scanId: string, afterId?: string): Promise<ScanEvent[]> {
      let events;
      if (afterId) {
        const afterEvent = await db.query.scanEvents.findFirst({
          where: eq(scanEvents.id, afterId),
        });
        if (afterEvent) {
          events = await db
            .select()
            .from(scanEvents)
            .where(
              and(
                eq(scanEvents.scanId, scanId),
                gt(scanEvents.timestamp, afterEvent.timestamp)
              )
            )
            .orderBy(scanEvents.timestamp);
        }
      }

      if (!events) {
        events = await db
          .select()
          .from(scanEvents)
          .where(eq(scanEvents.scanId, scanId))
          .orderBy(scanEvents.timestamp);
      }

      return events.map((e) => ({
        id: e.id,
        type: e.type as ScanEvent["type"],
        message: e.message,
        timestamp: e.timestamp.toISOString(),
        data: e.data ?? undefined,
      }));
    },

    async initChecks(scanId: string, checks: { name: string; category: string }[]) {
      if (checks.length === 0) return;
      // D1 has ~100 binding limit per query; 7 columns per check → batch of 14
      const batchSize = 14;
      for (let i = 0; i < checks.length; i += batchSize) {
        const chunk = checks.slice(i, i + batchSize);
        await db.insert(scanChecks).values(
          chunk.map((c) => ({
            id: crypto.randomUUID(),
            scanId,
            name: c.name,
            category: c.category,
            status: "pending",
            durationMs: 0,
            findingsCount: 0,
          }))
        );
      }
    },

    async bulkInsertChecks(scanId: string, checks: { name: string; category: string; status: string; durationMs: number; findingsCount: number; error?: string }[]) {
      if (checks.length === 0) return;
      // 8 columns per check → batch of 12
      const batchSize = 12;
      for (let i = 0; i < checks.length; i += batchSize) {
        const chunk = checks.slice(i, i + batchSize);
        await db.insert(scanChecks).values(
          chunk.map((c) => ({
            id: crypto.randomUUID(),
            scanId,
            name: c.name,
            category: c.category,
            status: c.status,
            durationMs: c.durationMs,
            findingsCount: c.findingsCount,
            error: c.error ?? null,
          }))
        );
      }
    },

    async updateCheck(scanId: string, name: string, update: Partial<CheckResult>) {
      await db
        .update(scanChecks)
        .set({
          ...(update.status && { status: update.status }),
          ...(update.durationMs !== undefined && { durationMs: update.durationMs }),
          ...(update.findingsCount !== undefined && { findingsCount: update.findingsCount }),
          ...(update.error !== undefined && { error: update.error }),
        })
        .where(and(eq(scanChecks.scanId, scanId), eq(scanChecks.name, name)));
    },

    async getChecksStatus(scanId: string) {
      const checks = await db
        .select()
        .from(scanChecks)
        .where(eq(scanChecks.scanId, scanId));

      return checks.map((c) => ({
        name: c.name,
        category: c.category,
        status: c.status,
        findingsCount: c.findingsCount ?? 0,
      }));
    },

    async listScans(userId: string) {
      const result = await db
        .select()
        .from(scans)
        .where(eq(scans.userId, userId))
        .orderBy(desc(scans.startedAt));

      return result.map((s) => ({
        id: s.id,
        url: s.url,
        status: s.status,
        startedAt: s.startedAt.toISOString(),
        completedAt: s.completedAt?.toISOString(),
        durationMs: s.durationMs ?? undefined,
        summary: s.summary,
      }));
    },

    async saveScreenshot(scanId: string, name: string, storageKey: string) {
      await db
        .insert(screenshots)
        .values({
          id: crypto.randomUUID(),
          scanId,
          name,
          storageKey,
        })
        .onConflictDoUpdate({
          target: [screenshots.scanId, screenshots.name],
          set: { storageKey },
        });
    },

    async listScreenshots(scanId: string): Promise<string[]> {
      const result = await db
        .select({ name: screenshots.name })
        .from(screenshots)
        .where(eq(screenshots.scanId, scanId))
        .orderBy(screenshots.name);
      return result.map((r) => r.name);
    },
  };
}

export type ScanRepo = ReturnType<typeof createScanRepo>;

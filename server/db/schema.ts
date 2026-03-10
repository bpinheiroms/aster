import { sqliteTable, text, integer, index, uniqueIndex } from "drizzle-orm/sqlite-core";

// ─── Scan tables ───────────────────────────────────────────────────────────

export const scans = sqliteTable(
  "scans",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull().default("anonymous"),
    url: text("url").notNull(),
    type: text("type").notNull().default("static"), // 'static' | 'browser'
    status: text("status").notNull().default("pending"),
    startedAt: integer("started_at", { mode: "timestamp" }).notNull().$defaultFn(() => new Date()),
    completedAt: integer("completed_at", { mode: "timestamp" }),
    durationMs: integer("duration_ms"),
    error: text("error"),
    summary: text("summary", { mode: "json" })
      .notNull()
      .$type<{ critical: number; high: number; medium: number; low: number; info: number; total: number }>()
      .default({ critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 }),
    progress: text("progress", { mode: "json" })
      .$type<{ completed: number; total: number; currentCheck?: string } | null>(),
    config: text("config", { mode: "json" }).$type<Record<string, any> | null>(),
    createdAt: integer("created_at", { mode: "timestamp" }).notNull().$defaultFn(() => new Date()),
  },
  (t) => [
    index("scans_user_id_idx").on(t.userId),
    index("scans_status_idx").on(t.status),
  ]
);

export const findings = sqliteTable(
  "findings",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    severity: text("severity").notNull(),
    category: text("category").notNull(),
    title: text("title").notNull(),
    description: text("description").notNull(),
    evidence: text("evidence").notNull(),
    remediation: text("remediation").notNull(),
    cweId: text("cwe_id").notNull(),
    createdAt: integer("created_at", { mode: "timestamp" }).notNull().$defaultFn(() => new Date()),
  },
  (t) => [
    index("findings_scan_id_idx").on(t.scanId),
    index("findings_severity_idx").on(t.scanId, t.severity),
  ]
);

export const scanChecks = sqliteTable(
  "scan_checks",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    category: text("category").notNull(),
    status: text("status").notNull().default("pending"),
    durationMs: integer("duration_ms").default(0),
    findingsCount: integer("findings_count").default(0),
    error: text("error"),
  },
  (t) => [
    index("scan_checks_scan_id_idx").on(t.scanId),
    uniqueIndex("scan_checks_unique_idx").on(t.scanId, t.name),
  ]
);

export const scanEvents = sqliteTable(
  "scan_events",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    type: text("type").notNull(),
    message: text("message").notNull(),
    data: text("data", { mode: "json" }).$type<Record<string, any> | null>(),
    timestamp: integer("timestamp", { mode: "timestamp" }).notNull().$defaultFn(() => new Date()),
  },
  (t) => [
    index("scan_events_scan_id_idx").on(t.scanId),
    index("scan_events_cursor_idx").on(t.scanId, t.timestamp),
  ]
);

export const screenshots = sqliteTable(
  "screenshots",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    storageKey: text("storage_key").notNull(),
    createdAt: integer("created_at", { mode: "timestamp" }).notNull().$defaultFn(() => new Date()),
  },
  (t) => [uniqueIndex("screenshots_scan_name_idx").on(t.scanId, t.name)]
);

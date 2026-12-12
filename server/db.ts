import { and, desc, eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/mysql2";
import mysql from "mysql2/promise";
import { ENV } from "./_core/env";
import {
  alerts,
  auditEvents,
  indicatorEnrichments,
  indicators,
  intelligenceSources,
  InsertUser,
  reportRuns,
  reportSchedules,
  users,
  workspaceMembers,
  workspaces,
} from "../drizzle/schema";

const IDLE_TIMEOUT_MS = 240_000;
const CONNECTION_LOST_CODES = new Set(["PROTOCOL_CONNECTION_LOST", "ECONNRESET", "EPIPE"]);

function isConnectionLost(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && CONNECTION_LOST_CODES.has(code);
}

function isReadStatement(query: unknown): boolean {
  const sql = typeof query === "string" ? query : (query as { sql?: unknown } | null)?.sql;
  return typeof sql === "string" && /^\s*(select|show)\b/i.test(sql);
}

function createDb(uri: string) {
  const pool = mysql.createPool({ uri, connectionLimit: 10, maxIdle: 5, idleTimeout: IDLE_TIMEOUT_MS });
  for (const method of ["query", "execute"] as const) {
    const run = pool[method].bind(pool) as (...args: unknown[]) => Promise<unknown>;
    const runWithRetry = async (...args: unknown[]) => {
      try {
        return await run(...args);
      } catch (error) {
        if (!isReadStatement(args[0]) || !isConnectionLost(error)) throw error;
        return run(...args);
      }
    };
    Object.assign(pool, { [method]: runWithRetry });
  }
  return drizzle(pool);
}

let _db: ReturnType<typeof createDb> | null = null;

export async function getDb() {
  if (!_db && process.env.DATABASE_URL) {
    try { _db = createDb(process.env.DATABASE_URL); }
    catch (error) { console.warn("[Database] Failed to connect:", error); _db = null; }
  }
  return _db;
}

export async function upsertUser(user: InsertUser): Promise<void> {
  if (!user.openId) throw new Error("User openId is required for upsert");
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const values: InsertUser = { openId: user.openId };
  const updateSet: Record<string, unknown> = {};
  for (const field of ["name", "email", "loginMethod"] as const) {
    if (user[field] !== undefined) { values[field] = user[field] ?? null; updateSet[field] = values[field]; }
  }
  if (user.lastSignedIn !== undefined) { values.lastSignedIn = user.lastSignedIn; updateSet.lastSignedIn = user.lastSignedIn; }
  if (user.role !== undefined) { values.role = user.role; updateSet.role = user.role; }
  else if (user.openId === ENV.ownerOpenId) { values.role = "admin"; updateSet.role = "admin"; }
  values.lastSignedIn ??= new Date();
  if (Object.keys(updateSet).length === 0) updateSet.lastSignedIn = new Date();
  await db.insert(users).values(values).onDuplicateKeyUpdate({ set: updateSet });
}

export async function getUserByOpenId(openId: string) {
  const db = await getDb();
  if (!db) return undefined;
  const result = await db.select().from(users).where(eq(users.openId, openId)).limit(1);
  return result[0];
}

export async function getOrCreateDefaultWorkspace(userId: number, displayName?: string) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const existing = await db.select({ workspace: workspaces }).from(workspaceMembers).innerJoin(workspaces, eq(workspaceMembers.workspaceId, workspaces.id)).where(eq(workspaceMembers.userId, userId)).limit(1);
  if (existing[0]?.workspace) return existing[0].workspace;

  const base = (displayName || "analyst").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 48) || "analyst";
  const slug = `${base}-${userId}`;
  const inserted = await db.insert(workspaces).values({ name: displayName ? `${displayName}'s SOC` : "Analyst SOC", slug, createdBy: userId });
  const workspaceId = Number(inserted[0].insertId);
  await db.insert(workspaceMembers).values({ workspaceId, userId, role: "owner" });
  const created = await db.select().from(workspaces).where(eq(workspaces.id, workspaceId)).limit(1);
  if (!created[0]) throw new Error("Workspace creation failed");
  return created[0];
}

export async function getWorkspaceMembership(userId: number, workspaceId: number) {
  const db = await getDb();
  if (!db) return undefined;
  const result = await db.select().from(workspaceMembers).where(and(eq(workspaceMembers.userId, userId), eq(workspaceMembers.workspaceId, workspaceId))).limit(1);
  return result[0];
}

export async function listIndicators(workspaceId: number, limit = 50) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  return db.select().from(indicators).where(eq(indicators.workspaceId, workspaceId)).orderBy(desc(indicators.lastSeenAt)).limit(Math.min(Math.max(limit, 1), 100));
}

export async function listOpenAlerts(workspaceId: number, limit = 25) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  return db.select().from(alerts).where(and(eq(alerts.workspaceId, workspaceId), eq(alerts.status, "open"))).orderBy(desc(alerts.createdAt)).limit(Math.min(Math.max(limit, 1), 100));
}

export async function recordAuditEvent(input: { workspaceId: number; actorUserId: number; action: string; entityType: string; entityId?: string; metadata?: Record<string, unknown> }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  await db.insert(auditEvents).values({ ...input, metadata: input.metadata ? JSON.stringify(input.metadata) : null });
}

export async function upsertIntelligenceSource(input: { workspaceId: number; name: string; kind: string; recordCount: number }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const existing = await db.select().from(intelligenceSources).where(and(eq(intelligenceSources.workspaceId, input.workspaceId), eq(intelligenceSources.name, input.name))).limit(1);
  if (existing[0]) {
    await db.update(intelligenceSources).set({ kind: input.kind, status: "healthy", lastSyncAt: new Date(), recordsIngested: input.recordCount }).where(eq(intelligenceSources.id, existing[0].id));
    return existing[0].id;
  }
  const inserted = await db.insert(intelligenceSources).values({ workspaceId: input.workspaceId, name: input.name, kind: input.kind, status: "healthy", lastSyncAt: new Date(), recordsIngested: input.recordCount });
  return Number(inserted[0].insertId);
}

export async function upsertIndicator(input: { workspaceId: number; sourceId: number; type: "ipv4" | "ipv6" | "domain" | "url" | "hash_sha256" | "hash_md5" | "email"; value: string; normalizedValue: string; severity: "critical" | "high" | "medium" | "low" | "unknown"; confidence: number; riskScore: number; tags: string[] }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const existing = await db.select().from(indicators).where(and(eq(indicators.workspaceId, input.workspaceId), eq(indicators.normalizedValue, input.normalizedValue))).limit(1);
  const now = new Date();
  if (existing[0]) {
    const current = existing[0];
    const currentTags = current.tags ? JSON.parse(current.tags) as string[] : [];
    const tags = [...new Set([...currentTags, ...input.tags])].slice(0, 20);
    await db.update(indicators).set({ sourceId: input.sourceId, value: input.value, severity: input.severity, confidence: Math.max(current.confidence, input.confidence), riskScore: Math.max(current.riskScore, input.riskScore), tags: JSON.stringify(tags), lastSeenAt: now, updatedAt: now }).where(eq(indicators.id, current.id));
    return { id: current.id, inserted: false };
  }
  const inserted = await db.insert(indicators).values({ workspaceId: input.workspaceId, sourceId: input.sourceId, type: input.type, value: input.value, normalizedValue: input.normalizedValue, severity: input.severity, confidence: input.confidence, riskScore: input.riskScore, tags: JSON.stringify(input.tags), firstSeenAt: now, lastSeenAt: now });
  return { id: Number(inserted[0].insertId), inserted: true };
}

export async function insertIndicatorEnrichment(input: { indicatorId: number; provider: string; reputation: number; verdict: string; rawSummary: string }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  await db.insert(indicatorEnrichments).values(input);
}

export async function ensureOpenAlert(input: { workspaceId: number; indicatorId: number; alertKey: string; title: string; detail: string; severity: "critical" | "high" | "medium" | "low" }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const existing = await db.select().from(alerts).where(and(eq(alerts.workspaceId, input.workspaceId), eq(alerts.indicatorId, input.indicatorId), eq(alerts.status, "open"))).limit(1);
  if (existing[0]) return { id: existing[0].id, created: false };
  const inserted = await db.insert(alerts).values(input);
  return { id: Number(inserted[0].insertId), created: true };
}

export async function acknowledgeAlert(workspaceId: number, alertId: number, userId: number) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const existing = await db.select().from(alerts).where(and(eq(alerts.id, alertId), eq(alerts.workspaceId, workspaceId))).limit(1);
  if (!existing[0]) return false;
  await db.update(alerts).set({ status: "acknowledged", assignedTo: userId, updatedAt: new Date() }).where(and(eq(alerts.id, alertId), eq(alerts.workspaceId, workspaceId)));
  return true;
}

export async function createReportSchedule(input: { workspaceId: number; createdBy: number; name: string; cadence: string; format: "json" | "csv" | "markdown" }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const result = await db.insert(reportSchedules).values(input);
  const created = await db.select().from(reportSchedules).where(eq(reportSchedules.id, Number(result[0].insertId))).limit(1);
  if (!created[0]) throw new Error("Report schedule creation failed");
  return created[0];
}

export async function createReportRun(input: { scheduleId?: number; workspaceId: number; format: "json" | "csv" | "markdown" }) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  const result = await db.insert(reportRuns).values(input);
  return Number(result[0].insertId);
}

export async function completeReportRun(runId: number, content: string) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  await db.update(reportRuns).set({ status: "completed", content, completedAt: new Date() }).where(eq(reportRuns.id, runId));
}

export async function listReportRuns(workspaceId: number, limit = 20) {
  const db = await getDb();
  if (!db) throw new Error("Database is not available");
  return db.select().from(reportRuns).where(eq(reportRuns.workspaceId, workspaceId)).orderBy(desc(reportRuns.startedAt)).limit(Math.min(Math.max(limit, 1), 50));
}

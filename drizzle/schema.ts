import { int, index, mysqlEnum, mysqlTable, primaryKey, text, timestamp, uniqueIndex, varchar } from "drizzle-orm/mysql-core";

export const users = mysqlTable("users", {
  id: int("id").autoincrement().primaryKey(),
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull(),
});

export const workspaces = mysqlTable("workspaces", {
  id: int("id").autoincrement().primaryKey(),
  name: varchar("name", { length: 120 }).notNull(),
  slug: varchar("slug", { length: 80 }).notNull(),
  createdBy: int("createdBy").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
}, table => ({
  slugUnique: uniqueIndex("workspaces_slug_unique").on(table.slug),
  creatorIdx: index("workspaces_created_by_idx").on(table.createdBy),
}));

export const workspaceMembers = mysqlTable("workspace_members", {
  workspaceId: int("workspaceId").notNull(),
  userId: int("userId").notNull(),
  role: mysqlEnum("role", ["analyst", "manager", "owner"]).default("analyst").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
}, table => ({
  pk: primaryKey({ columns: [table.workspaceId, table.userId] }),
  userIdx: index("workspace_members_user_idx").on(table.userId),
}));

export const intelligenceSources = mysqlTable("intelligence_sources", {
  id: int("id").autoincrement().primaryKey(),
  workspaceId: int("workspaceId").notNull(),
  name: varchar("name", { length: 120 }).notNull(),
  kind: varchar("kind", { length: 40 }).notNull(),
  status: mysqlEnum("status", ["healthy", "degraded", "disabled"]).default("healthy").notNull(),
  lastSyncAt: timestamp("lastSyncAt"),
  recordsIngested: int("recordsIngested").default(0).notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
}, table => ({
  workspaceIdx: index("sources_workspace_idx").on(table.workspaceId),
  nameUnique: uniqueIndex("sources_workspace_name_unique").on(table.workspaceId, table.name),
}));

export const indicators = mysqlTable("indicators", {
  id: int("id").autoincrement().primaryKey(),
  workspaceId: int("workspaceId").notNull(),
  sourceId: int("sourceId"),
  type: mysqlEnum("type", ["ipv4", "ipv6", "domain", "url", "hash_sha256", "hash_md5", "email"]).notNull(),
  value: varchar("value", { length: 2048 }).notNull(),
  normalizedValue: varchar("normalizedValue", { length: 2048 }).notNull(),
  severity: mysqlEnum("severity", ["critical", "high", "medium", "low", "unknown"]).default("unknown").notNull(),
  confidence: int("confidence").default(0).notNull(),
  riskScore: int("riskScore").default(0).notNull(),
  firstSeenAt: timestamp("firstSeenAt").defaultNow().notNull(),
  lastSeenAt: timestamp("lastSeenAt").defaultNow().notNull(),
  tags: text("tags"),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
}, table => ({
  workspaceValueUnique: uniqueIndex("indicators_workspace_normalized_unique").on(table.workspaceId, table.normalizedValue),
  workspaceIdx: index("indicators_workspace_idx").on(table.workspaceId),
  severityIdx: index("indicators_severity_idx").on(table.workspaceId, table.severity),
  lastSeenIdx: index("indicators_last_seen_idx").on(table.workspaceId, table.lastSeenAt),
}));

export const alerts = mysqlTable("alerts", {
  id: int("id").autoincrement().primaryKey(),
  workspaceId: int("workspaceId").notNull(),
  indicatorId: int("indicatorId"),
  alertKey: varchar("alertKey", { length: 80 }).notNull(),
  title: varchar("title", { length: 180 }).notNull(),
  detail: text("detail").notNull(),
  severity: mysqlEnum("severity", ["critical", "high", "medium", "low"]).notNull(),
  status: mysqlEnum("status", ["open", "acknowledged", "resolved", "dismissed"]).default("open").notNull(),
  assignedTo: int("assignedTo"),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
}, table => ({
  workspaceIdx: index("alerts_workspace_idx").on(table.workspaceId),
  statusIdx: index("alerts_status_idx").on(table.workspaceId, table.status),
}));

export const indicatorEnrichments = mysqlTable("indicator_enrichments", {
  id: int("id").autoincrement().primaryKey(),
  indicatorId: int("indicatorId").notNull(),
  provider: varchar("provider", { length: 80 }).notNull(),
  reputation: int("reputation"),
  verdict: varchar("verdict", { length: 40 }),
  rawSummary: text("rawSummary"),
  observedAt: timestamp("observedAt").defaultNow().notNull(),
}, table => ({
  indicatorIdx: index("enrichments_indicator_idx").on(table.indicatorId),
}));

export const auditEvents = mysqlTable("audit_events", {
  id: int("id").autoincrement().primaryKey(),
  workspaceId: int("workspaceId").notNull(),
  actorUserId: int("actorUserId").notNull(),
  action: varchar("action", { length: 80 }).notNull(),
  entityType: varchar("entityType", { length: 40 }).notNull(),
  entityId: varchar("entityId", { length: 80 }),
  metadata: text("metadata"),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
}, table => ({
  workspaceIdx: index("audit_workspace_idx").on(table.workspaceId, table.createdAt),
  actorIdx: index("audit_actor_idx").on(table.actorUserId),
}));

export const reportSchedules = mysqlTable("report_schedules", {
  id: int("id").autoincrement().primaryKey(),
  workspaceId: int("workspaceId").notNull(),
  createdBy: int("createdBy").notNull(),
  name: varchar("name", { length: 120 }).notNull(),
  cadence: varchar("cadence", { length: 80 }).notNull(),
  format: mysqlEnum("format", ["json", "csv", "markdown"]).default("markdown").notNull(),
  enabled: int("enabled").default(1).notNull(),
  taskUid: varchar("taskUid", { length: 120 }),
  lastRunAt: timestamp("lastRunAt"),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
}, table => ({
  workspaceIdx: index("report_schedules_workspace_idx").on(table.workspaceId),
  taskIdx: uniqueIndex("report_schedules_task_uid_unique").on(table.taskUid),
}));

export const reportRuns = mysqlTable("report_runs", {
  id: int("id").autoincrement().primaryKey(),
  scheduleId: int("scheduleId"),
  workspaceId: int("workspaceId").notNull(),
  status: mysqlEnum("status", ["running", "completed", "failed"]).default("running").notNull(),
  format: mysqlEnum("format", ["json", "csv", "markdown"]).notNull(),
  content: text("content"),
  error: text("error"),
  startedAt: timestamp("startedAt").defaultNow().notNull(),
  completedAt: timestamp("completedAt"),
}, table => ({
  workspaceIdx: index("report_runs_workspace_idx").on(table.workspaceId, table.startedAt),
  scheduleIdx: index("report_runs_schedule_idx").on(table.scheduleId),
}));

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;
export type Workspace = typeof workspaces.$inferSelect;
export type WorkspaceMember = typeof workspaceMembers.$inferSelect;
export type IntelligenceSource = typeof intelligenceSources.$inferSelect;
export type Indicator = typeof indicators.$inferSelect;
export type Alert = typeof alerts.$inferSelect;
export type AuditEvent = typeof auditEvents.$inferSelect;
export type ReportSchedule = typeof reportSchedules.$inferSelect;
export type ReportRun = typeof reportRuns.$inferSelect;

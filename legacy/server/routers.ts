import { z } from "zod";
import { COOKIE_NAME } from "@shared/const";
import { getSessionCookieOptions } from "./_core/cookies";
import { systemRouter } from "./_core/systemRouter";
import { adminProcedure, protectedProcedure, publicProcedure, router } from "./_core/trpc";
import { acknowledgeAlert, completeReportRun, createReportRun, createReportSchedule, getOrCreateDefaultWorkspace, getWorkspaceMembership, listIndicators, listOpenAlerts, listReportRuns, recordAuditEvent } from "./db";
import { demoAdapter, createStixBundleAdapter } from "./intelligence/adapters";
import { ingestIndicators } from "./intelligence/ingestion";
import { ingestionRequestSchema } from "./intelligence/validation";
import { buildWorkspaceSummary, renderReport, type ReportFormat } from "./reports";

const workspaceIdInput = z.object({ workspaceId: z.number().int().positive() });

async function requireWorkspaceMember(userId: number, workspaceId: number) {
  const membership = await getWorkspaceMembership(userId, workspaceId);
  if (!membership) throw new Error("Workspace membership required");
  return membership;
}

export const appRouter = router({
  system: systemRouter,
  auth: router({
    me: publicProcedure.query(opts => opts.ctx.user),
    logout: publicProcedure.mutation(({ ctx }) => {
      const cookieOptions = getSessionCookieOptions(ctx.req);
      ctx.res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: -1 });
      return { success: true } as const;
    }),
  }),
  workspace: router({
    current: protectedProcedure.query(async ({ ctx }) => {
      const workspace = await getOrCreateDefaultWorkspace(ctx.user.id, ctx.user.name ?? undefined);
      const membership = await getWorkspaceMembership(ctx.user.id, workspace.id);
      return { workspace, membership };
    }),
    access: protectedProcedure.input(workspaceIdInput).query(async ({ ctx, input }) => {
      return requireWorkspaceMember(ctx.user.id, input.workspaceId);
    }),
  }),
  intelligence: router({
    indicators: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), limit: z.number().int().min(1).max(100).optional() })).query(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return listIndicators(input.workspaceId, input.limit);
    }),
    openAlerts: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), limit: z.number().int().min(1).max(100).optional() })).query(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return listOpenAlerts(input.workspaceId, input.limit);
    }),
    summary: protectedProcedure.input(workspaceIdInput).query(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return buildWorkspaceSummary(input.workspaceId);
    }),
    ingest: protectedProcedure.input(ingestionRequestSchema).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return ingestIndicators({ ...input, actorUserId: ctx.user.id });
    }),
    ingestDemo: protectedProcedure.input(workspaceIdInput).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      const records = await demoAdapter.collect();
      return ingestIndicators({ workspaceId: input.workspaceId, actorUserId: ctx.user.id, sourceName: "UTIAS Demo Feed", sourceKind: demoAdapter.kind, records });
    }),
    ingestStixBundle: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), bundle: z.object({ type: z.literal("bundle"), objects: z.array(z.unknown()).max(500) }) })).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      const adapter = createStixBundleAdapter(input.bundle);
      const records = await adapter.collect();
      return ingestIndicators({ workspaceId: input.workspaceId, actorUserId: ctx.user.id, sourceName: "STIX 2.1 Bundle", sourceKind: adapter.kind, records });
    }),
    acknowledgeAlert: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), alertId: z.number().int().positive() })).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      const updated = await acknowledgeAlert(input.workspaceId, input.alertId, ctx.user.id);
      if (!updated) return { accepted: false, alertId: input.alertId } as const;
      await recordAuditEvent({ workspaceId: input.workspaceId, actorUserId: ctx.user.id, action: "alert.acknowledge_requested", entityType: "alert", entityId: String(input.alertId) });
      return { accepted: true, alertId: input.alertId } as const;
    }),
  }),
  reports: router({
    generate: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), format: z.enum(["json", "csv", "markdown"]) })).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      const format = input.format as ReportFormat;
      const runId = await createReportRun({ workspaceId: input.workspaceId, format });
      const content = renderReport(await buildWorkspaceSummary(input.workspaceId), format);
      await completeReportRun(runId, content);
      await recordAuditEvent({ workspaceId: input.workspaceId, actorUserId: ctx.user.id, action: "report.generate", entityType: "report_run", entityId: String(runId), metadata: { format } });
      return { runId, format, content };
    }),
    createSchedule: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), name: z.string().trim().min(1).max(120), cadence: z.string().trim().regex(/^([0-5]?\d) ([01]?\d|2[0-3]) \* \* \* \*$/), format: z.enum(["json", "csv", "markdown"]) })).mutation(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return createReportSchedule({ ...input, createdBy: ctx.user.id });
    }),
    runs: protectedProcedure.input(z.object({ workspaceId: z.number().int().positive(), limit: z.number().int().min(1).max(50).optional() })).query(async ({ ctx, input }) => {
      await requireWorkspaceMember(ctx.user.id, input.workspaceId);
      return listReportRuns(input.workspaceId, input.limit);
    }),
  }),
  admin: router({
    health: adminProcedure.query(() => ({ ok: true, scope: "admin" as const })),
  }),
});

export type AppRouter = typeof appRouter;

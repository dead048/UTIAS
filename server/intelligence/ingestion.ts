import { ensureOpenAlert, insertIndicatorEnrichment, recordAuditEvent, upsertIndicator, upsertIntelligenceSource } from "../db";
import { buildReputationEvidence, calculateRiskScore } from "./reputation";
import { normalizeBatch, type IndicatorInput } from "./validation";

export async function ingestIndicators(input: { workspaceId: number; actorUserId: number; sourceName: string; sourceKind: string; records: IndicatorInput[] }) {
  const { accepted, rejected } = normalizeBatch(input.records);
  const sourceId = await upsertIntelligenceSource({ workspaceId: input.workspaceId, name: input.sourceName, kind: input.sourceKind, recordCount: accepted.length });
  let inserted = 0;
  let deduplicated = 0;
  let alertsCreated = 0;

  for (const indicator of accepted) {
    const score = calculateRiskScore(indicator);
    const result = await upsertIndicator({ workspaceId: input.workspaceId, sourceId, ...indicator, riskScore: score });
    if (result.inserted) inserted += 1;
    else deduplicated += 1;

    const evidence = buildReputationEvidence(indicator, score);
    await insertIndicatorEnrichment({ indicatorId: result.id, provider: "utias-deterministic", reputation: score, verdict: evidence.verdict, rawSummary: evidence.summary });
    if (score >= 80) {
      const alert = await ensureOpenAlert({ workspaceId: input.workspaceId, indicatorId: result.id, alertKey: `indicator-${result.id}`, title: "High-confidence malicious indicator", detail: evidence.summary, severity: indicator.severity === "critical" ? "critical" : "high" });
      if (alert.created) alertsCreated += 1;
    }
  }

  await recordAuditEvent({
    workspaceId: input.workspaceId,
    actorUserId: input.actorUserId,
    action: "indicator.ingest",
    entityType: "source",
    entityId: String(sourceId),
    metadata: { sourceName: input.sourceName, sourceKind: input.sourceKind, received: input.records.length, accepted: accepted.length, rejected: rejected.length, inserted, deduplicated, alertsCreated },
  });

  return { sourceId, received: input.records.length, accepted: accepted.length, rejected, inserted, deduplicated, alertsCreated };
}

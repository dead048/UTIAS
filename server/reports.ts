import { listIndicators, listOpenAlerts } from "./db";

export type ReportFormat = "json" | "csv" | "markdown";

export async function buildWorkspaceSummary(workspaceId: number) {
  const [indicators, openAlerts] = await Promise.all([listIndicators(workspaceId, 100), listOpenAlerts(workspaceId, 100)]);
  const bySeverity = indicators.reduce<Record<string, number>>((result, item) => { result[item.severity] = (result[item.severity] ?? 0) + 1; return result; }, {});
  const byType = indicators.reduce<Record<string, number>>((result, item) => { result[item.type] = (result[item.type] ?? 0) + 1; return result; }, {});
  const averageRisk = indicators.length ? Math.round(indicators.reduce((total, item) => total + item.riskScore, 0) / indicators.length) : 0;
  return { generatedAt: new Date().toISOString(), workspaceId, indicators: { sampleSize: indicators.length, bySeverity, byType, averageRisk }, alerts: { open: openAlerts.length, critical: openAlerts.filter(alert => alert.severity === "critical").length, high: openAlerts.filter(alert => alert.severity === "high").length } };
}

export function renderReport(summary: Awaited<ReturnType<typeof buildWorkspaceSummary>>, format: ReportFormat) {
  if (format === "json") return JSON.stringify(summary, null, 2);
  if (format === "csv") return ["metric,value", `generated_at,${summary.generatedAt}`, `workspace_id,${summary.workspaceId}`, `indicator_sample_size,${summary.indicators.sampleSize}`, `average_risk,${summary.indicators.averageRisk}`, `open_alerts,${summary.alerts.open}`, `critical_alerts,${summary.alerts.critical}`, `high_alerts,${summary.alerts.high}`, ...Object.entries(summary.indicators.bySeverity).map(([key, value]) => `severity_${key},${value}`), ...Object.entries(summary.indicators.byType).map(([key, value]) => `type_${key},${value}`)].join("\n");
  return `# UTIAS workspace report\n\nGenerated: ${summary.generatedAt}\nWorkspace: ${summary.workspaceId}\n\n## Indicators\n\n- Sample size: ${summary.indicators.sampleSize}\n- Average risk score: ${summary.indicators.averageRisk}/100\n- Severity mix: ${Object.entries(summary.indicators.bySeverity).map(([key, value]) => `${key} ${value}`).join(", ") || "No indicators"}\n\n## Alerts\n\n- Open: ${summary.alerts.open}\n- Critical: ${summary.alerts.critical}\n- High: ${summary.alerts.high}\n`;
}

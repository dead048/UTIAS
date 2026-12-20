import type { NormalizedIndicator } from "./validation";

const severityWeight: Record<NormalizedIndicator["severity"], number> = { critical: 40, high: 30, medium: 20, low: 10, unknown: 0 };
const typeWeight: Record<NormalizedIndicator["type"], number> = { ipv4: 12, ipv6: 12, domain: 10, url: 14, hash_sha256: 8, hash_md5: 10, email: 4 };

export function calculateRiskScore(indicator: NormalizedIndicator) {
  const tagWeight = indicator.tags.reduce((score, tag) => score + (/c2|ransom|malware|phish|credential|botnet|tor/i.test(tag) ? 8 : 1), 0);
  const confidenceWeight = Math.round(indicator.confidence * 0.28);
  return Math.min(100, severityWeight[indicator.severity] + typeWeight[indicator.type] + tagWeight + confidenceWeight);
}

export function reputationVerdict(score: number) {
  if (score >= 80) return "malicious-likely" as const;
  if (score >= 60) return "suspicious" as const;
  if (score >= 35) return "review" as const;
  return "low-signal" as const;
}

export function buildReputationEvidence(indicator: NormalizedIndicator, score: number) {
  const reasons = [`${indicator.type} indicator`, `${indicator.confidence}% source confidence`];
  if (indicator.severity !== "unknown") reasons.push(`${indicator.severity} source severity`);
  if (indicator.tags.length) reasons.push(`tags: ${indicator.tags.slice(0, 4).join(", ")}`);
  return { score, verdict: reputationVerdict(score), summary: `Deterministic UTIAS score based on ${reasons.join("; ")}. No external provider verdict was assumed.` };
}

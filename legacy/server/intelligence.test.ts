import { describe, expect, it } from "vitest";
import { createStixBundleAdapter } from "./intelligence/adapters";
import { buildReputationEvidence, calculateRiskScore } from "./intelligence/reputation";
import { normalizeBatch, normalizeIndicator } from "./intelligence/validation";

describe("UTIAS IOC validation", () => {
  it("normalizes case, deobfuscation, and duplicate tags", () => {
    const result = normalizeIndicator({ type: "url", value: "hxxp://Login-Verification[.]NET/a", severity: "medium", confidence: 70, tags: ["Phishing", "phishing"] });
    expect(result.normalizedValue).toBe("http://login-verification.net/a");
    expect(result.tags).toEqual(["phishing"]);
  });

  it("rejects malformed values without throwing for a batch", () => {
    const result = normalizeBatch([
      { type: "ipv4", value: "not-an-ip", severity: "high", confidence: 80, tags: [] },
      { type: "domain", value: "example.com", severity: "low", confidence: 20, tags: [] },
    ]);
    expect(result.accepted).toHaveLength(1);
    expect(result.rejected[0]?.reason).toContain("IPv4");
  });
});

describe("UTIAS reputation", () => {
  it("keeps risk scores bounded and evidence explicit", () => {
    const indicator = normalizeIndicator({ type: "domain", value: "malicious.example", severity: "critical", confidence: 100, tags: ["c2", "ransomware"] });
    const score = calculateRiskScore(indicator);
    const evidence = buildReputationEvidence(indicator, score);
    expect(score).toBeGreaterThanOrEqual(80);
    expect(score).toBeLessThanOrEqual(100);
    expect(evidence.summary).toContain("No external provider verdict");
  });
});

describe("STIX adapter", () => {
  it("accepts simple STIX indicator patterns and ignores unsupported objects", async () => {
    const adapter = createStixBundleAdapter({ objects: [
      { type: "indicator", pattern: "[domain:value = 'evil.example']", labels: ["phishing"], confidence: 88 },
      { type: "malware", name: "ignored" },
    ] });
    const records = await adapter.collect();
    expect(records).toHaveLength(1);
    expect(records[0]?.type).toBe("domain");
  });
});

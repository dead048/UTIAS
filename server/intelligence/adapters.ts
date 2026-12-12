import { indicatorInputSchema, type IndicatorInput } from "./validation";

export type SourceAdapter = {
  kind: string;
  collect: () => Promise<IndicatorInput[]>;
};

const demoRecords: IndicatorInput[] = [
  { type: "ipv4", value: "185.220.101.44", severity: "critical", confidence: 97, tags: ["tor-exit", "c2"] },
  { type: "domain", value: "cdn-updates-secure.com", severity: "high", confidence: 91, tags: ["phishing", "credential-theft"] },
  { type: "hash_sha256", value: "b7e3c9a1d8c7e0a2f6f1b0d4c8e9a1f2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8", severity: "high", confidence: 89, tags: ["ransomware", "lockbit"] },
  { type: "url", value: "hxxp://login-verification[.]net/a", severity: "medium", confidence: 76, tags: ["brand-abuse"] },
];

export const demoAdapter: SourceAdapter = {
  kind: "demo",
  collect: async () => demoRecords.map(record => indicatorInputSchema.parse(record)),
};

export function createStixBundleAdapter(bundle: unknown): SourceAdapter {
  return {
    kind: "stix-2.1",
    collect: async () => {
      if (!bundle || typeof bundle !== "object" || !Array.isArray((bundle as { objects?: unknown }).objects)) throw new Error("Invalid STIX bundle");
      const records: IndicatorInput[] = [];
      for (const object of (bundle as { objects: unknown[] }).objects.slice(0, 500)) {
        if (!object || typeof object !== "object") continue;
        const item = object as { type?: unknown; pattern?: unknown; labels?: unknown[]; confidence?: unknown };
        if (item.type !== "indicator" || typeof item.pattern !== "string") continue;
        const match = item.pattern.match(/^\[([a-z0-9-]+):value\s*=\s*'([^']+)'\]$/i);
        if (!match) continue;
        const mappedType = ({ ipv4: "ipv4", ipv6: "ipv6", domain: "domain", url: "url", "file:hashes.'SHA-256'": "hash_sha256", "file:hashes.MD5": "hash_md5", email: "email" } as Record<string, IndicatorInput["type"]>)[match[1].toLowerCase()];
        if (!mappedType) continue;
        records.push(indicatorInputSchema.parse({ type: mappedType, value: match[2], severity: "unknown", confidence: typeof item.confidence === "number" ? item.confidence : 0, tags: Array.isArray(item.labels) ? item.labels.filter((label): label is string => typeof label === "string").slice(0, 20) : [] }));
      }
      return records;
    },
  };
}

import { isIP } from "node:net";
import { z } from "zod";

export const iocTypeSchema = z.enum(["ipv4", "ipv6", "domain", "url", "hash_sha256", "hash_md5", "email"]);
export const severitySchema = z.enum(["critical", "high", "medium", "low", "unknown"]);

export const indicatorInputSchema = z.object({
  type: iocTypeSchema,
  value: z.string().trim().min(1).max(2048),
  severity: severitySchema.default("unknown"),
  confidence: z.number().int().min(0).max(100).default(0),
  tags: z.array(z.string().trim().min(1).max(40)).max(20).default([]),
});

export const ingestionRequestSchema = z.object({
  workspaceId: z.number().int().positive(),
  sourceName: z.string().trim().min(1).max(120),
  sourceKind: z.string().trim().min(1).max(40),
  records: z.array(indicatorInputSchema).min(1).max(500),
});

export type IndicatorInput = z.infer<typeof indicatorInputSchema>;
export type NormalizedIndicator = IndicatorInput & { normalizedValue: string };

const domainPattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const controlCharacters = /[\u0000-\u001f\u007f]/;

function deobfuscateUrl(value: string) {
  return value.replace(/^hxxps?:\/\//i, match => match.toLowerCase().startsWith("hxxps") ? "https://" : "http://").replace(/\[\.\]/g, ".");
}

export function normalizeIndicator(input: IndicatorInput): NormalizedIndicator {
  const value = input.value.trim();
  if (controlCharacters.test(value)) throw new Error("IOC contains control characters");
  let normalizedValue = value;

  if (input.type === "ipv4" && isIP(value) !== 4) throw new Error("Invalid IPv4 indicator");
  if (input.type === "ipv6" && isIP(value) !== 6) throw new Error("Invalid IPv6 indicator");
  if (input.type === "domain") {
    normalizedValue = value.toLowerCase().replace(/\.$/, "");
    if (!domainPattern.test(normalizedValue) || normalizedValue.includes("..")) throw new Error("Invalid domain indicator");
  }
  if (input.type === "url") {
    const candidate = deobfuscateUrl(value);
    let parsed: URL;
    try { parsed = new URL(candidate); } catch { throw new Error("Invalid URL indicator"); }
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP(S) URL indicators are accepted");
    if (parsed.username || parsed.password) throw new Error("URL credentials are not accepted");
    parsed.hash = "";
    normalizedValue = parsed.toString().toLowerCase();
  }
  if (input.type === "hash_sha256" && !/^[a-f0-9]{64}$/i.test(value)) throw new Error("Invalid SHA-256 indicator");
  if (input.type === "hash_md5" && !/^[a-f0-9]{32}$/i.test(value)) throw new Error("Invalid MD5 indicator");
  if (input.type === "email" && (!emailPattern.test(value) || value.length > 320)) throw new Error("Invalid email indicator");
  if (input.type === "hash_sha256" || input.type === "hash_md5" || input.type === "email") normalizedValue = value.toLowerCase();

  return { ...input, value, normalizedValue, tags: [...new Set(input.tags.map(tag => tag.toLowerCase()))] };
}

export function normalizeBatch(records: IndicatorInput[]) {
  const accepted: NormalizedIndicator[] = [];
  const rejected: Array<{ value: string; reason: string }> = [];
  for (const record of records) {
    try { accepted.push(normalizeIndicator(record)); }
    catch (error) { rejected.push({ value: record.value, reason: error instanceof Error ? error.message : "Invalid IOC" }); }
  }
  return { accepted, rejected };
}

/**
 * Anomaly scores and threat-intelligence lookups.
 *
 * These live in MCP servers (sentinelx-anomaly and sentinelx-threat-intel).
 * The backend serves them at GET /anomalies and GET /threat-intel through a
 * long-lived MCP connection, so the types come from the OpenAPI contract.
 * The mock reads answers recorded from the MCP tools themselves, and
 * `normalizeIntel` turns those into the backend's normalised shape.
 */

import type { components } from "./generated/schema";

type Schemas = components["schemas"];

export type AnomalyFeature = Schemas["FeatureExplanation"];
/** One (entity, hour) window the Isolation Forest scored. */
export type AnomalyWindow = Schemas["AnomalyWindow"];
export type AnomalyReport = Schemas["AnomalyList"];

export const INDICATOR_TYPES = ["ip", "domain", "sha256", "cve"] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];

/**
 * A threat-intelligence answer, normalised across indicator types:
 * type, value, found, label, confidence, reason, tags, source, simulated, and
 * the source's original answer in `details`.
 * `label` is malicious, suspicious, benign, unknown, or for CVEs
 * known_exploited / not_listed.
 */
export type IntelResult = Schemas["ThreatIntelResult"];

const KNOWN = new Set([
  "ip",
  "indicator",
  "indicator_type",
  "source",
  "simulated",
  "found",
  "label",
  "confidence",
  "reason",
  "tags",
  "cve_id",
  "in_sample",
  "entry",
  "message",
  "hash",
  "domain",
]);

/**
 * Turn a threat-intel MCP tool's raw answer into the backend's normalised
 * shape (used by the mock, which replays raw tool answers). CVE lookups answer
 * with in_sample/entry/message instead of found/label/reason.
 */
export function normalizeIntel(type: IndicatorType, value: string, raw: Record<string, unknown>): IntelResult {
  const text = (v: unknown) => (typeof v === "string" ? v : "");
  if (type === "cve") {
    const listed = raw.in_sample === true;
    return {
      type,
      value,
      found: listed,
      label: listed ? "known_exploited" : "not_listed",
      confidence: null,
      reason: text(raw.message),
      tags: [],
      source: text(raw.source),
      simulated: raw.simulated !== false,
      details: raw,
    };
  }
  return {
    type,
    value,
    found: raw.found === true,
    label: text(raw.label) || "unknown",
    confidence: typeof raw.confidence === "number" ? raw.confidence : null,
    reason: text(raw.reason),
    tags: Array.isArray(raw.tags) ? raw.tags.filter((t): t is string => typeof t === "string") : [],
    source: text(raw.source),
    simulated: raw.simulated !== false,
    details: raw,
  };
}

/**
 * Extra facts from the source's original answer worth showing (category,
 * resolves_to, a CVE's vendor and product...), skipping what the card
 * already shows.
 */
export function intelExtras(result: IntelResult): Record<string, string> {
  const extra: Record<string, string> = {};
  const details = result.details ?? {};
  for (const [k, v] of Object.entries(details)) {
    if (KNOWN.has(k) || v === null || v === undefined) continue;
    extra[k] = typeof v === "string" ? v : JSON.stringify(v);
  }
  const entry = details.entry;
  if (entry && typeof entry === "object") {
    for (const [k, v] of Object.entries(entry as Record<string, unknown>)) extra[k] = String(v);
  }
  return extra;
}

/** Check an indicator's format before looking it up, like the MCP server does. */
export function validateIndicator(type: IndicatorType, value: string): string | null {
  const v = value.trim();
  if (!v) return "Enter an indicator to look up.";
  if (type === "ip" && !/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(v)) {
    return "Enter an IPv4 address such as 203.0.113.45.";
  }
  if (type === "domain" && !/^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v)) {
    return "Enter a domain such as invoice-portal.example.";
  }
  if (type === "sha256" && !/^[a-f0-9]{64}$/i.test(v)) return "A SHA-256 hash is 64 hexadecimal characters.";
  if (type === "cve" && !/^CVE-\d{4}-\d{4,7}$/i.test(v)) return "Enter a CVE id such as CVE-2021-44228.";
  return null;
}

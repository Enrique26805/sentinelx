/**
 * Anomaly scores and threat-intelligence lookups.
 *
 * In SentinelX these live in MCP servers (sentinelx-anomaly and
 * sentinelx-threat-intel). The backend does not publish REST endpoints for
 * them yet, so these types follow the MCP tools' own output, which is what we
 * asked the backend to pass through. When the endpoints appear in
 * docs/api/openapi.json, swap these hand-written types for generated ones.
 */

export interface AnomalyFeature {
  feature: string;
  description: string;
  value: number;
  baseline_median: number;
  /** How many "typical spreads" away from normal this value is. */
  robust_z: number;
}

/** One (entity, hour) window the Isolation Forest scored. */
export interface AnomalyWindow {
  entity: string;
  window_start: string;
  window_end: string;
  /** 0 to 1; higher is more unusual. */
  anomaly_score: number;
  is_anomaly: boolean;
  users: string[];
  hosts: string[];
  event_counts: Record<string, number>;
  top_features: AnomalyFeature[];
  event_ids: string[];
  event_ids_truncated?: boolean;
}

export interface AnomalyReport {
  source: string;
  simulated: boolean;
  interpretation: string;
  /** Windows scoring at or above this count as anomalies. */
  threshold: number;
  windows_scored: number;
  anomalous_windows: number;
  windows: AnomalyWindow[];
}

export const INDICATOR_TYPES = ["ip", "domain", "sha256", "cve"] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];

/** A threat-intelligence answer, normalised across indicator types. */
export interface IntelResult {
  type: IndicatorType;
  value: string;
  found: boolean;
  /** malicious, suspicious, benign, unknown, or for CVEs known_exploited / not_listed. */
  label: string;
  /** 0 to 100 when the source gives one. */
  confidence: number | null;
  reason: string;
  tags: string[];
  source: string;
  simulated: boolean;
  /** Any extra fields the source sent (category, resolves_to, vendor...). */
  extra: Record<string, string>;
}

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

/** Turn any of the threat-intel tools' answers into one shape for the screen. */
export function normalizeIntel(type: IndicatorType, value: string, raw: Record<string, unknown>): IntelResult {
  const text = (v: unknown) => (typeof v === "string" ? v : "");
  const extra: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!KNOWN.has(k) && v !== null && v !== undefined) extra[k] = typeof v === "string" ? v : JSON.stringify(v);
  }
  if (type === "cve") {
    const listed = raw.in_sample === true;
    const entry = (raw.entry ?? {}) as Record<string, unknown>;
    for (const [k, v] of Object.entries(entry)) extra[k] = String(v);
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
      extra,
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
    extra,
  };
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

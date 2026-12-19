/**
 * Mock anomaly and threat-intel data, recorded from SentinelX's own MCP
 * servers: the Isolation Forest's top 12 windows of the lab week, and the
 * threat-intel server's answers for the lab's indicators.
 */

import { normalizeIntel, type AnomalyReport, type IndicatorType, type IntelResult } from "../threats";
import anomalies from "./fixtures/anomalies.json";
import intel from "./fixtures/threat-intel.json";

export const MOCK_ANOMALIES = anomalies as AnomalyReport;
const MOCK_INTEL = intel as Record<string, Record<string, unknown>>;

/** Same answer the threat-intel server gives for something it doesn't know. */
function notFound(type: IndicatorType, value: string): Record<string, unknown> {
  if (type === "cve") {
    return {
      cve_id: value,
      source: "Offline sample of the CISA KEV catalogue",
      simulated: true,
      in_sample: false,
      entry: null,
      message: "Not in the small offline sample; check the live CISA catalogue.",
    };
  }
  return {
    indicator_type: type,
    indicator: value,
    source: "SentinelX mock threat-intelligence data",
    simulated: true,
    found: false,
    label: "unknown",
    confidence: null,
    reason: `No entry in the local mock dataset; this does not mean the ${type} is safe.`,
    tags: [],
  };
}

export function mockLookup(type: IndicatorType, value: string): IntelResult {
  const key = type === "cve" ? `cve:${value.toUpperCase()}` : `${type}:${value.toLowerCase()}`;
  return normalizeIntel(type, value, MOCK_INTEL[key] ?? notFound(type, value));
}

/** Indicators the mock knows, offered as examples on the lookup form. */
export const EXAMPLE_INDICATORS: { type: IndicatorType; value: string }[] = Object.keys(MOCK_INTEL)
  .map((key) => {
    const [type, ...rest] = key.split(":");
    return { type: type as IndicatorType, value: rest.join(":") };
  })
  .filter((e) => MOCK_INTEL[`${e.type}:${e.value}`].found === true || MOCK_INTEL[`${e.type}:${e.value}`].in_sample === true);

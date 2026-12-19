/**
 * Safe readers for an alert's `details` object.
 *
 * `details` is free-form JSON: each rule or model puts different keys in it,
 * and the type is `{ [key: string]: unknown }`. These helpers check the type
 * of each value before using it, so a missing or odd value can't crash a page.
 */

import type { Alert } from "./types";

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

export function alertDescription(alert: Alert): string | null {
  const value = alert.details.description;
  return typeof value === "string" && value.trim() ? value : null;
}

export function alertHosts(alert: Alert): string[] {
  return stringList(alert.details.hosts);
}

/** Every IP the alert mentions: the source IP first, then related IPs. */
export function alertIps(alert: Alert): string[] {
  const related = stringList(alert.details.related_ips);
  return [...(alert.src_ip ? [alert.src_ip] : []), ...related.filter((ip) => ip !== alert.src_ip)];
}

export function alertConfidence(alert: Alert): number | null {
  const value = alert.details.confidence;
  return typeof value === "number" && value >= 0 && value <= 1 ? value : null;
}

export function alertEventCount(alert: Alert): number {
  const value = alert.details.event_count;
  return typeof value === "number" ? value : alert.event_ids.length;
}

/** Keys shown elsewhere in the panel, so the "Other details" list skips them. */
const KNOWN_KEYS = new Set(["description", "hosts", "related_ips", "confidence", "event_count"]);

/** Remaining details as label/value text pairs, for display. */
export function otherDetails(alert: Alert): [string, string][] {
  return Object.entries(alert.details)
    .filter(([key]) => !KNOWN_KEYS.has(key))
    .map(([key, value]) => [
      key,
      typeof value === "string" ? value : JSON.stringify(value),
    ]);
}

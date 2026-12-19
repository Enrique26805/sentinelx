/**
 * Pure functions that filter, sort and count alerts.
 *
 * The backend filters on a single severity and status. The queue needs more
 * (several severities at once, free-text search, sort order), so the
 * dashboard's server applies these functions to the alerts it fetched. They
 * are pure (no I/O), which makes them easy to unit-test.
 */

import { alertHosts, alertIps } from "./alert-details";
import {
  ALERT_STATUSES,
  SEVERITIES,
  alertRef,
  type Alert,
  type AlertQuery,
  type AlertSort,
  type IncidentQuery,
  INCIDENT_STATUSES,
  type Severity,
} from "./types";

/** Lower number = more urgent. Used to sort by severity. */
export const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function matchesSearch(alert: Alert, search: string): boolean {
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [
    alertRef(alert.id),
    alert.summary,
    alert.rule,
    ...alert.users,
    ...alertIps(alert),
    ...alertHosts(alert),
    ...alert.techniques.map((t) => t.id),
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(needle);
}

export function filterAlerts(alerts: Alert[], query: AlertQuery): Alert[] {
  return alerts.filter(
    (a) =>
      (!query.severity?.length || query.severity.includes(a.severity)) &&
      (!query.status?.length || query.status.includes(a.status)) &&
      (!query.source?.length || query.source.includes(a.source)) &&
      matchesSearch(a, query.search ?? ""),
  );
}

export function sortAlerts(alerts: Alert[], sort: AlertSort = "severity"): Alert[] {
  const byTime = (a: Alert, b: Alert) =>
    Date.parse(b.first_seen) - Date.parse(a.first_seen) || b.id - a.id;
  const copy = [...alerts];
  if (sort === "newest") return copy.sort(byTime);
  if (sort === "oldest") return copy.sort((a, b) => -byTime(a, b));
  // Default triage order: worst severity first, newest first within a severity.
  return copy.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || byTime(a, b));
}

export function openBySeverity(alerts: Alert[]): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const a of alerts) if (a.status !== "closed") counts[a.severity] += 1;
  return counts;
}

export function sourcesOf(alerts: Alert[]): string[] {
  return [...new Set(alerts.map((a) => a.source))].sort();
}

/** Build the whole queue response from every alert the backend returned. */
export function buildAlertList(all: Alert[], query: AlertQuery, asOf: string) {
  const items = sortAlerts(filterAlerts(all, query), query.sort);
  return {
    items,
    total: items.length,
    openBySeverity: openBySeverity(all),
    sources: sourcesOf(all),
    asOf,
  };
}

type SearchParams = Record<string, string | string[] | undefined>;

const first = (raw: string | string[] | undefined) => (Array.isArray(raw) ? raw[0] : raw);

/** Keep only values from an allowed list, so a hand-edited URL can't break anything. */
function pickList<T extends string>(raw: string | string[] | undefined, allowed?: readonly T[]): T[] {
  const values = (Array.isArray(raw) ? raw : (raw ?? "").split(","))
    .map((v) => v.trim())
    .filter((v) => v && v.length <= 64);
  if (!allowed) return values as T[];
  return values.filter((v): v is T => (allowed as readonly string[]).includes(v));
}

/** Turn the alert queue's URL query string into a typed, validated AlertQuery. */
export function parseAlertQuery(params: SearchParams): AlertQuery {
  const sortRaw = first(params.sort);
  const sort: AlertSort =
    sortRaw === "newest" || sortRaw === "oldest" || sortRaw === "severity" ? sortRaw : "severity";
  return {
    severity: pickList(params.severity, SEVERITIES),
    status: pickList(params.status, ALERT_STATUSES),
    source: pickList<string>(params.source).filter((s) => /^[a-z0-9_-]+$/i.test(s)),
    search: (first(params.q) ?? "").slice(0, 200),
    sort,
  };
}

export function parseIncidentQuery(params: SearchParams): IncidentQuery {
  return {
    status: pickList(params.status, INCIDENT_STATUSES),
    severity: pickList(params.severity, SEVERITIES),
  };
}

/** Parse a numeric id from the URL; anything else is "not found". */
export function parseId(raw: string | string[] | undefined): number | null {
  const value = first(raw);
  if (!value || !/^\d{1,9}$/.test(value)) return null;
  return Number(value);
}

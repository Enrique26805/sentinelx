/**
 * Pure functions that filter, sort and count alerts.
 *
 * They are kept separate from the mock API so they can be unit-tested and so
 * the URL-parsing code can reuse them. The real backend filters on the server;
 * these functions then only describe the expected behaviour.
 */

import {
  ALERT_SOURCES,
  ALERT_STATUSES,
  SEVERITIES,
  type Alert,
  type AlertQuery,
  type AlertSort,
  type AlertStatus,
  type Severity,
} from "./types";

/** Lower number = more urgent. Used to sort by severity. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function matchesSearch(alert: Alert, search: string): boolean {
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [
    alert.id,
    alert.title,
    alert.rule,
    ...alert.entities.users,
    ...alert.entities.ips,
    ...alert.entities.hosts,
    ...alert.mitre.map((t) => t.id),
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
  const byTime = (a: Alert, b: Alert) => Date.parse(b.createdAt) - Date.parse(a.createdAt);
  const copy = [...alerts];
  if (sort === "newest") return copy.sort(byTime);
  if (sort === "oldest") return copy.sort((a, b) => -byTime(a, b));
  // Default triage order: worst severity first, newest first within a severity.
  return copy.sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || byTime(a, b),
  );
}

export function countBy<K extends string>(
  alerts: Alert[],
  keys: readonly K[],
  pick: (a: Alert) => K,
): Record<K, number> {
  const counts = Object.fromEntries(keys.map((k) => [k, 0])) as Record<K, number>;
  for (const a of alerts) counts[pick(a)] += 1;
  return counts;
}

export const countBySeverity = (alerts: Alert[]) =>
  countBy<Severity>(alerts, SEVERITIES, (a) => a.severity);
export const countByStatus = (alerts: Alert[]) =>
  countBy<AlertStatus>(alerts, ALERT_STATUSES, (a) => a.status);

type SearchParams = Record<string, string | string[] | undefined>;

/** Keep only values from an allowed list, so a hand-edited URL can't break anything. */
function pickList<T extends string>(raw: string | string[] | undefined, allowed: readonly T[]): T[] {
  const values = (Array.isArray(raw) ? raw : (raw ?? "").split(","))
    .map((v) => v.trim())
    .filter(Boolean);
  return values.filter((v): v is T => (allowed as readonly string[]).includes(v));
}

/** Turn the page's URL query string into a typed, validated AlertQuery. */
export function parseAlertQuery(params: SearchParams): AlertQuery {
  const sortRaw = Array.isArray(params.sort) ? params.sort[0] : params.sort;
  const sort: AlertSort =
    sortRaw === "newest" || sortRaw === "oldest" || sortRaw === "severity" ? sortRaw : "severity";
  const searchRaw = Array.isArray(params.q) ? params.q[0] : params.q;
  return {
    severity: pickList(params.severity, SEVERITIES),
    status: pickList(params.status, ALERT_STATUSES),
    source: pickList(params.source, ALERT_SOURCES),
    search: (searchRaw ?? "").slice(0, 200),
    sort,
  };
}

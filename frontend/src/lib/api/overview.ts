/**
 * Numbers for the overview page, worked out from alerts, incidents and
 * investigations. Pure functions: the same data always gives the same numbers.
 */

import { tacticFor, TACTIC_ORDER } from "@/lib/mitre";
import { alertIps } from "./alert-details";
import type { Alert, IncidentSummary, InvestigationSummary, Severity } from "./types";

export interface DayCount {
  /** UTC date, YYYY-MM-DD. */
  day: string;
  total: number;
  bySeverity: Record<Severity, number>;
}

/** Alerts per UTC day for the `days` days ending on the newest alert's day. */
export function alertsPerDay(alerts: Alert[], days = 7): DayCount[] {
  if (!alerts.length) return [];
  const dayOf = (iso: string) => iso.slice(0, 10);
  const newest = alerts.map((a) => dayOf(a.first_seen)).sort().at(-1)!;
  const end = Date.parse(`${newest}T00:00:00Z`);
  const result: DayCount[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const day = new Date(end - i * 86_400_000).toISOString().slice(0, 10);
    const today = alerts.filter((a) => dayOf(a.first_seen) === day);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
    for (const a of today) bySeverity[a.severity] += 1;
    result.push({ day, total: today.length, bySeverity });
  }
  return result;
}

export interface EntityCount {
  value: string;
  kind: "ip" | "user";
  count: number;
}

/** The IPs and users that appear in the most open alerts. */
export function topEntities(alerts: Alert[], limit = 6): EntityCount[] {
  const counts = new Map<string, EntityCount>();
  const add = (value: string, kind: "ip" | "user") => {
    const key = `${kind}:${value}`;
    const current = counts.get(key) ?? { value, kind, count: 0 };
    current.count += 1;
    counts.set(key, current);
  };
  for (const alert of alerts) {
    if (alert.status === "closed") continue;
    alertIps(alert).forEach((ip) => add(ip, "ip"));
    alert.users.forEach((u) => add(u, "user"));
  }
  return [...counts.values()].sort((a, b) => b.count - a.count || a.value.localeCompare(b.value)).slice(0, limit);
}

/** How many open alerts touch each ATT&CK tactic, in attack order. */
export function tacticCounts(alerts: Alert[]): { tactic: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const alert of alerts) {
    if (alert.status === "closed") continue;
    const tactics = new Set(alert.techniques.map((t) => tacticFor(t.id)).filter(Boolean) as string[]);
    tactics.forEach((t) => counts.set(t, (counts.get(t) ?? 0) + 1));
  }
  return TACTIC_ORDER.filter((t) => counts.has(t)).map((tactic) => ({ tactic, count: counts.get(tactic)! }));
}

export interface Kpis {
  openAlerts: number;
  criticalOpenAlerts: number;
  untriagedAlerts: number;
  openIncidents: number;
  investigationsRunning: number;
  maliciousVerdicts: number;
}

export function kpis(alerts: Alert[], incidents: IncidentSummary[], investigations: InvestigationSummary[]): Kpis {
  const open = alerts.filter((a) => a.status !== "closed");
  return {
    openAlerts: open.length,
    criticalOpenAlerts: open.filter((a) => a.severity === "critical").length,
    untriagedAlerts: alerts.filter((a) => a.status === "new").length,
    openIncidents: incidents.filter((i) => i.status !== "closed" && i.status !== "resolved").length,
    investigationsRunning: investigations.filter((i) => i.status === "queued" || i.status === "running").length,
    maliciousVerdicts: investigations.filter((i) => i.verdict === "malicious").length,
  };
}

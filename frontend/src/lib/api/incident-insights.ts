/**
 * Facts the incident page works out from an incident's linked alerts:
 * which ATT&CK techniques were seen (grouped by tactic) and which users, IPs
 * and hosts are involved. Pure functions, so they are easy to test.
 */

import { TACTIC_ORDER, tacticFor } from "@/lib/mitre";
import { alertHosts, alertIps } from "./alert-details";
import type { Alert, Technique } from "./types";

export interface TacticGroup {
  tactic: string;
  techniques: Technique[];
}

export function techniquesByTactic(alerts: Alert[]): TacticGroup[] {
  const seen = new Map<string, Technique>();
  for (const alert of alerts) for (const t of alert.techniques) seen.set(t.id, t);
  const groups = new Map<string, Technique[]>();
  for (const t of seen.values()) {
    const tactic = tacticFor(t.id) ?? "Other";
    groups.set(tactic, [...(groups.get(tactic) ?? []), t]);
  }
  const rank = (tactic: string) => {
    const i = TACTIC_ORDER.indexOf(tactic);
    return i === -1 ? TACTIC_ORDER.length : i;
  };
  return [...groups.entries()]
    .sort(([a], [b]) => rank(a) - rank(b))
    .map(([tactic, techniques]) => ({
      tactic,
      techniques: techniques.sort((a, b) => a.id.localeCompare(b.id)),
    }));
}

export interface InvolvedEntities {
  users: string[];
  ips: string[];
  hosts: string[];
}

export function involvedEntities(alerts: Alert[]): InvolvedEntities {
  const unique = (values: string[]) => [...new Set(values)].sort();
  return {
    users: unique(alerts.flatMap((a) => a.users)),
    ips: unique(alerts.flatMap(alertIps)),
    hosts: unique(alerts.flatMap(alertHosts)),
  };
}

/**
 * Domain types shared by every screen of the SentinelX dashboard.
 *
 * These types are the frontend's side of the API contract. The mock API and
 * the real HTTP client both return exactly these shapes, so the screens never
 * know (or care) which one is behind them.
 */

/** How bad something is. Ordered from worst to least bad. */
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Where an alert is in the analyst's workflow. */
export const ALERT_STATUSES = ["new", "triaging", "escalated", "closed"] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

/** What raised the alert. */
export const ALERT_SOURCES = ["detection_rule", "anomaly_model", "threat_intel"] as const;
export type AlertSource = (typeof ALERT_SOURCES)[number];

/** A MITRE ATT&CK technique, e.g. T1110.001 Password Guessing. */
export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

/** The users, IP addresses and hosts an alert or incident is about. */
export interface Entities {
  users: string[];
  ips: string[];
  hosts: string[];
}

/** One alert in the queue: a signal that something needs a human to look. */
export interface Alert {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  source: AlertSource;
  /** Detection rule or model that fired, e.g. "brute_force". */
  rule: string;
  createdAt: string;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  entities: Entities;
  mitre: MitreTechnique[];
  /** 0 to 1: how sure the detector is that this is worth looking at. */
  confidence: number;
  assignee: string | null;
  incidentId: string | null;
}

export type AlertSort = "severity" | "newest" | "oldest";

/** Query options for the alert queue. Every field is optional. */
export interface AlertQuery {
  severity?: Severity[];
  status?: AlertStatus[];
  source?: AlertSource[];
  /** Free text matched against title, id, rule, users, IPs and hosts. */
  search?: string;
  sort?: AlertSort;
}

export interface AlertListResponse {
  items: Alert[];
  total: number;
  /** Open (not closed) alerts per severity, ignoring filters, for the summary cards. */
  openBySeverity: Record<Severity, number>;
  /** All alerts per status, ignoring filters. */
  countsByStatus: Record<AlertStatus, number>;
  /** When this data was read. Ages ("3h ago") are measured from here. */
  asOf: string;
}

/**
 * Domain types for the SentinelX dashboard.
 *
 * The backend publishes its API contract as OpenAPI (docs/api/openapi.json).
 * `npm run api:types` turns that file into TypeScript in generated/schema.ts,
 * and this file gives those generated types friendly names. If the backend
 * changes a field, regenerating the types makes TypeScript point at every
 * screen that needs to change. CI fails if the generated file is out of date.
 */

import type { components } from "./generated/schema";

type Schemas = components["schemas"];

export type Alert = Schemas["AlertRead"];
export type AlertPage = Schemas["AlertPage"];
export type AlertUpdate = Schemas["AlertUpdate"];
export type Incident = Schemas["IncidentRead"];
export type IncidentSummary = Schemas["IncidentSummary"];
export type IncidentPage = Schemas["IncidentPage"];
export type IncidentUpdate = Schemas["IncidentUpdate"];
export type Note = Schemas["NoteRead"];
export type Timeline = Schemas["Timeline"];
export type TimelineEntry = Schemas["TimelineEntry"];
export type Technique = Schemas["Technique"];
export type Health = Schemas["Health"];

export type Severity = Alert["severity"];
export type AlertStatus = Alert["status"];
export type IncidentStatus = Incident["status"];

/**
 * Build a list that must contain every member of a union type. If the backend
 * adds a status, TypeScript reports an error here until the list is updated.
 */
const allOf =
  <T extends string>() =>
  <const L extends readonly T[]>(list: L & ([T] extends [L[number]] ? unknown : never)) =>
    list;

/** Worst first. */
export const SEVERITIES = allOf<Severity>()(["critical", "high", "medium", "low"]);
export const ALERT_STATUSES = allOf<AlertStatus>()(["new", "triaged", "closed"]);
export const INCIDENT_STATUSES = allOf<IncidentStatus>()([
  "open",
  "investigating",
  "contained",
  "resolved",
  "closed",
]);

export type AlertSort = "severity" | "newest" | "oldest";

/**
 * What the alert queue can ask for. The backend filters on one severity and
 * one status; search, multi-select and sorting are done by the dashboard's
 * server (see lib/api/filters.ts).
 */
export interface AlertQuery {
  severity?: Severity[];
  status?: AlertStatus[];
  source?: string[];
  /** Free text matched against summary, rule, users, IPs, hosts and ATT&CK ids. */
  search?: string;
  sort?: AlertSort;
}

export interface AlertListResponse {
  items: Alert[];
  total: number;
  /** Open (not closed) alerts per severity, ignoring filters, for the summary cards. */
  openBySeverity: Record<Severity, number>;
  /** Every alert source present in the queue, for the source filter. */
  sources: string[];
  /** When this data was read. Ages ("3h ago") are measured from here. */
  asOf: string;
}

export interface IncidentQuery {
  status?: IncidentStatus[];
  severity?: Severity[];
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  asOf: string;
}

/** Readable references: alert 1007 shows as ALR-1007, incident 2001 as INC-2001. */
export const alertRef = (id: number) => `ALR-${id}`;
export const incidentRef = (id: number) => `INC-${id}`;

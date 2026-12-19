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
export type WhoAmI = Schemas["WhoAmI"];
export type Role = WhoAmI["role"];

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

export type Investigation = Schemas["InvestigationRead"];
export type InvestigationSummary = Schemas["InvestigationSummary"];
export type InvestigationCreate = Schemas["InvestigationCreate"];
export type InvestigationReport = Schemas["InvestigationReport"];
export type Step = Schemas["StepRead"];
export type Evidence = Schemas["EvidenceRead"];
export type Finding = Schemas["Finding"];
export type ProposedAction = Schemas["ProposedAction"];
export type AttackTimelineEntry = Schemas["AttackTimelineEntry"];

export type InvestigationStatus = Investigation["status"];
export type InvestigationMode = Investigation["mode"];
export type Verdict = NonNullable<Investigation["verdict"]>;
/** How an evidence item or finding is known: seen in data, worked out, from an outside source, or a guess. */
export type Confidence = Evidence["confidence"];

export const INVESTIGATION_STATUSES = allOf<InvestigationStatus>()(["queued", "running", "completed", "failed"]);
export const CONFIDENCE_LEVELS = allOf<Confidence>()(["observed", "derived", "external", "hypothesis"]);
export const VERDICTS = allOf<Verdict>()(["malicious", "suspicious", "inconclusive", "benign"]);

/** Statuses after which an investigation never changes again. */
export const isFinished = (status: InvestigationStatus) => status === "completed" || status === "failed";

export interface InvestigationQuery {
  status?: InvestigationStatus[];
  incidentId?: number;
}

export interface InvestigationListResponse {
  items: InvestigationSummary[];
  total: number;
  asOf: string;
}

export const investigationRef = (id: number) => `INV-${id}`;

export type Approval = Schemas["Approval"];
export type ApprovalStatus = Approval["status"];
export type ApprovalDecision = Schemas["ApprovalDecision"];
export type CaseFile = Schemas["CaseRead"];
export type CaseSummary = Schemas["CaseSummary"];
export type AuditEvent = Schemas["AuditEventRead"];

export const APPROVAL_STATUSES = allOf<ApprovalStatus>()(["pending", "approved", "rejected"]);

/** Roles in increasing order of power, as the backend defines them. */
export const ROLES = allOf<Role>()(["viewer", "analyst", "admin"]);
export const hasRole = (role: Role, minimum: Role) => ROLES.indexOf(role) >= ROLES.indexOf(minimum);

export type KnowledgeSearch = Schemas["KnowledgeSearch"];
export type KnowledgePassage = Schemas["KnowledgePassage"];
export type RelatedKnowledge = Schemas["RelatedKnowledge"];
export type AgentDetails = Schemas["AgentDetails"];
export type McpServerHealth = Schemas["McpServerHealth"];
export type McpTool = Schemas["McpTool"];
export type Planner = NonNullable<InvestigationCreate["planner"]>;

/**
 * The one interface every screen uses to read and change SentinelX data.
 *
 * Two implementations exist: the mock API (synthetic data in memory) and the
 * HTTP client for the FastAPI backend. Screens call `getApi()` and never pick
 * an implementation themselves, so switching is a configuration change.
 */

import type {
  Alert,
  AlertListResponse,
  AlertQuery,
  AlertStatus,
  Health,
  Incident,
  IncidentListResponse,
  IncidentQuery,
  IncidentUpdate,
  Investigation,
  InvestigationCreate,
  InvestigationListResponse,
  InvestigationQuery,
  Note,
  Timeline,
} from "./types";

export interface SentinelApi {
  /** "mock" or "http", shown in the sidebar so nobody mistakes demo data for real data. */
  readonly kind: "mock" | "http";
  health(): Promise<Health>;
  listAlerts(query?: AlertQuery): Promise<AlertListResponse>;
  getAlert(id: number): Promise<Alert | null>;
  updateAlertStatus(id: number, status: AlertStatus): Promise<Alert>;
  listIncidents(query?: IncidentQuery): Promise<IncidentListResponse>;
  getIncident(id: number): Promise<Incident | null>;
  getTimeline(id: number): Promise<Timeline | null>;
  updateIncident(id: number, update: IncidentUpdate): Promise<Incident>;
  addNote(incidentId: number, message: string): Promise<Note>;
  listInvestigations(query?: InvestigationQuery): Promise<InvestigationListResponse>;
  getInvestigation(id: number): Promise<Investigation | null>;
  /** Queue an investigation. It runs in the background; follow it with the events stream. */
  startInvestigation(body: InvestigationCreate): Promise<Investigation>;
}

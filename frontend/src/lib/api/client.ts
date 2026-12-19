/**
 * The one interface every screen uses to read and change SentinelX data.
 *
 * Two implementations exist: the mock API (synthetic data in memory) and the
 * HTTP client for the FastAPI backend. Screens call `getApi()` and never pick
 * an implementation themselves, so switching is a configuration change.
 */

import type {
  KnowledgeSearch,
  McpServerHealth,
  McpTool,
  Approval,
  ApprovalDecision,
  AuditEvent,
  CaseFile,
  CaseSummary,
  Alert,
  AlertListResponse,
  AlertQuery,
  AlertStatus,
  Health,
  WhoAmI,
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
import type { AnomalyReport, IndicatorType, IntelResult } from "./threats";

export interface SentinelApi {
  /** "mock" or "http", shown in the sidebar so nobody mistakes demo data for real data. */
  readonly kind: "mock" | "http";
  health(): Promise<Health>;
  /** Who the dashboard acts as on the backend, and with which role. */
  whoAmI(): Promise<WhoAmI>;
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
  /** Anomaly model results, or null if this backend does not offer them yet. */
  getAnomalies(): Promise<AnomalyReport | null>;
  /** Look one indicator up, or null if this backend does not offer lookups yet. */
  lookupIndicator(type: IndicatorType, value: string): Promise<IntelResult | null>;
  /** Response actions waiting for (or past) a human decision. */
  listApprovals(status?: Approval["status"]): Promise<Approval[]>;
  /** Record a decision. Needs an admin identity; nothing is executed by SentinelX. */
  decideApproval(id: string, decision: ApprovalDecision): Promise<Approval>;
  listCases(): Promise<CaseSummary[]>;
  getCase(id: string): Promise<CaseFile | null>;
  /** The audit log, newest first, or null if this identity may not read it (admins only). */
  listAudit(limit?: number): Promise<AuditEvent[] | null>;
  /** Search the security knowledge base (RAG). Results are reference material, not evidence. */
  searchKnowledge(query: string, limit?: number): Promise<KnowledgeSearch | null>;
  /** Health and usage of each MCP server the backend connects to. */
  listMcpServers(): Promise<McpServerHealth[] | null>;
  /** Every MCP tool with its permission class (read, case or response). */
  listMcpTools(): Promise<McpTool[] | null>;
}

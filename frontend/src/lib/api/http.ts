/**
 * The real API client: talks to the FastAPI backend over HTTP.
 *
 * It runs only on the dashboard's server (Server Components and Server
 * Actions), never in the browser. So the backend address stays private, the
 * browser needs no CORS permission, and the backend can sit on an internal
 * Docker network.
 */

import type { SentinelApi } from "./client";
import { buildAlertList } from "./filters";
import { filterIncidents } from "./mock/mockApi";
import type { AnomalyReport, IntelResult } from "./threats";
import type {
  Alert,
  Health,
  Incident,
  IncidentSummary,
  Approval,
  AuditEvent,
  CaseFile,
  CaseSummary,
  Investigation,
  InvestigationSummary,
  KnowledgeSearch,
  McpServerHealth,
  McpTool,
  Note,
  Timeline,
  WhoAmI,
} from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** The backend's largest page size (`limit` is capped at 200). */
const PAGE_SIZE = 200;
/** Safety stop: never page through more than this many records. */
const MAX_RECORDS = 5000;

type Fetch = typeof fetch;
/** The shape of AlertPage and IncidentPage in the contract. */
type Page<T> = { items: T[]; total: number; limit: number; offset: number };

/**
 * @param apiKey Sent as the X-API-Key header on every request. The backend
 *   uses it to know who is asking and which role they have.
 */
export function createHttpApi(baseUrl: string, fetchImpl: Fetch = fetch, apiKey?: string): SentinelApi {
  const root = baseUrl.replace(/\/+$/, "");

  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetchImpl(`${root}/api/v1${path}`, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(apiKey ? { "X-API-Key": apiKey } : {}),
      },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      // Show the backend's own message when it sends one ({"detail": "..."}).
      let detail = res.statusText;
      try {
        const body = (await res.json()) as { detail?: unknown };
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        /* the body was not JSON */
      }
      throw new ApiError(`${init?.method ?? "GET"} ${path} failed: ${detail}`, res.status);
    }
    return (await res.json()) as T;
  }

  /** GET that turns 404 into null, for "show this one record" pages. */
  async function getOrNull<T>(path: string): Promise<T | null> {
    try {
      return await request<T>(path);
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) return null;
      throw error;
    }
  }

  /** Follow limit/offset pagination until every record is read. `path` may end in "?" or "&". */
  async function readAll<T>(path: string): Promise<T[]> {
    const items: T[] = [];
    const prefix = /[?&]$/.test(path) ? path : `${path}?`;
    for (let offset = 0; offset < MAX_RECORDS; offset += PAGE_SIZE) {
      const page = await request<Page<T>>(`${prefix}limit=${PAGE_SIZE}&offset=${offset}`);
      items.push(...page.items);
      if (items.length >= page.total || page.items.length === 0) break;
    }
    return items;
  }

  return {
    kind: "http",
    health: () => request<Health>("/health"),
    whoAmI: () => request<WhoAmI>("/me"),
    async listAlerts(query = {}) {
      const all = await readAll<Alert>("/alerts");
      return buildAlertList(all, query, new Date().toISOString());
    },
    getAlert: (id) => getOrNull<Alert>(`/alerts/${id}`),
    updateAlertStatus: (id, status) =>
      request<Alert>(`/alerts/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }),
    async listIncidents(query = {}) {
      const items = filterIncidents(await readAll<IncidentSummary>("/incidents"), query);
      return { items, total: items.length, asOf: new Date().toISOString() };
    },
    getIncident: (id) => getOrNull<Incident>(`/incidents/${id}`),
    getTimeline: (id) => getOrNull<Timeline>(`/incidents/${id}/timeline`),
    updateIncident: (id, update) =>
      request<Incident>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(update) }),
    addNote: (incidentId, message) =>
      request<Note>(`/incidents/${incidentId}/notes`, {
        method: "POST",
        body: JSON.stringify({ message }),
      }),
    async listInvestigations(query = {}) {
      const path = query.incidentId ? `/investigations?incident_id=${query.incidentId}&` : "/investigations?";
      const all = await readAll<InvestigationSummary>(path);
      const items = query.status?.length ? all.filter((i) => query.status!.includes(i.status)) : all;
      return { items, total: items.length, asOf: new Date().toISOString() };
    },
    getInvestigation: (id) => getOrNull<Investigation>(`/investigations/${id}`),
    startInvestigation: (body) =>
      request<Investigation>("/investigations", { method: "POST", body: JSON.stringify(body) }),
    // Older backends lack these endpoints: a 404 means "not offered", shown as such.
    getAnomalies: () => getOrNull<AnomalyReport>("/anomalies?limit=25"),
    listApprovals: (status) => request<Approval[]>(status ? `/approvals?status=${status}` : "/approvals"),
    decideApproval: (id, decision) =>
      request<Approval>(`/approvals/${encodeURIComponent(id)}/decision`, {
        method: "POST",
        body: JSON.stringify(decision),
      }),
    listCases: () => request<CaseSummary[]>("/cases"),
    getCase: (id) => getOrNull<CaseFile>(`/cases/${encodeURIComponent(id)}`),
    async listAudit(limit = 50) {
      try {
        return (await request<{ items: AuditEvent[] }>(`/audit?limit=${Math.min(200, limit)}`)).items;
      } catch (error) {
        // 401/403: this identity may not read the audit log (admins only).
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return null;
        throw error;
      }
    },
    lookupIndicator(type, value) {
      return getOrNull<IntelResult>(`/threat-intel?${new URLSearchParams({ type, value })}`);
    },
    searchKnowledge(query, limit = 8) {
      return getOrNull<KnowledgeSearch>(`/knowledge/search?${new URLSearchParams({ q: query, limit: String(limit) })}`);
    },
    listMcpServers: () => getOrNull<McpServerHealth[]>("/mcp/servers"),
    listMcpTools: () => getOrNull<McpTool[]>("/mcp/tools"),
  };
}

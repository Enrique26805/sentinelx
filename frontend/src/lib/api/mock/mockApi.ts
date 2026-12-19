import type { SentinelApi } from "../client";
import { buildAlertList } from "../filters";
import type { IncidentQuery } from "../types";
import { MOCK_AS_OF } from "./alerts";
import { MockStore } from "./store";
import { MOCK_ANOMALIES, mockLookup } from "./threats";
import { MOCK_MCP_SERVERS, MOCK_MCP_TOOLS, mockSearchKnowledge } from "./knowledge";

/** Filter incidents the way the list page needs (the API does one value at a time). */
export function filterIncidents<T extends { status: string; severity: string }>(
  items: T[],
  query: IncidentQuery,
): T[] {
  return items.filter(
    (i) =>
      (!query.status?.length || (query.status as string[]).includes(i.status)) &&
      (!query.severity?.length || (query.severity as string[]).includes(i.severity)),
  );
}

export const MOCK_ACTOR = "demo-admin";

/** Make a mock API around its own store (tests make a fresh one each time). */
export function createMockApi(store = new MockStore()): SentinelApi {
  return {
    kind: "mock",
    async health() {
      return { status: "ok", database: "ok", version: "mock", auth_required: false };
    },
    async whoAmI() {
      // An admin, so the approval workflow can be tried in demo mode.
      return { name: MOCK_ACTOR, role: "admin", authenticated: true, auth_required: false };
    },
    async listAlerts(query = {}) {
      return buildAlertList(store.allAlerts(), query, MOCK_AS_OF);
    },
    async getAlert(id) {
      return store.alert(id);
    },
    async updateAlertStatus(id, status) {
      return store.setAlertStatus(id, status);
    },
    async listIncidents(query = {}) {
      const items = filterIncidents(store.incidentSummaries(), query);
      return { items, total: items.length, asOf: MOCK_AS_OF };
    },
    async getIncident(id) {
      return store.incident(id);
    },
    async getTimeline(id) {
      return store.timeline(id);
    },
    async updateIncident(id, update) {
      return store.updateIncident(id, update);
    },
    async addNote(incidentId, message) {
      return store.addNote(incidentId, message);
    },
    async listInvestigations(query = {}) {
      const items = store
        .investigationSummaries()
        .filter(
          (i) =>
            (!query.status?.length || query.status.includes(i.status)) &&
            (query.incidentId === undefined || i.incident_id === query.incidentId),
        );
      return { items, total: items.length, asOf: MOCK_AS_OF };
    },
    async getInvestigation(id) {
      return store.investigation(id);
    },
    async startInvestigation(body) {
      return store.startInvestigation(body);
    },
    async getAnomalies() {
      return structuredClone(MOCK_ANOMALIES);
    },
    async lookupIndicator(type, value) {
      return mockLookup(type, value);
    },
    async listApprovals(status) {
      return store.approvalList(status);
    },
    async decideApproval(id, decision) {
      return store.decide(id, decision, MOCK_ACTOR);
    },
    async listCases() {
      return store.caseSummaries();
    },
    async getCase(id) {
      return store.caseFile(id);
    },
    async listAudit(limit) {
      return store.auditLog(limit);
    },
    async searchKnowledge(query, limit) {
      return mockSearchKnowledge(query, limit);
    },
    async listMcpServers() {
      return structuredClone(MOCK_MCP_SERVERS);
    },
    async listMcpTools() {
      return structuredClone(MOCK_MCP_TOOLS);
    },
  };
}

/**
 * One shared mock per server process, so changes survive page loads. It is
 * kept on `globalThis` because Next.js may load this module more than once
 * (for example once for pages and once for Route Handlers, or again after a
 * hot reload); a plain module variable would then give each copy its own data,
 * and the live-progress stream would not see an investigation a page started.
 */
const globalStore = globalThis as typeof globalThis & { __sentinelxMockApi?: SentinelApi };
export const mockApi: SentinelApi = (globalStore.__sentinelxMockApi ??= createMockApi());

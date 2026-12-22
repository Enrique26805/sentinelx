/**
 * An in-memory "database" for the mock API.
 *
 * It copies the backend's rules (src/sentinelx/backend/services.py) so the
 * dashboard behaves the same against the mock as against the real API: a
 * status change writes a note, the timeline merges alerts and notes, and so
 * on. In the running dashboard each request rebuilds its own store from the
 * visitor's cookie (see session.ts).
 */

import type {
  Alert,
  AlertStatus,
  Incident,
  IncidentSummary,
  IncidentUpdate,
  Approval,
  ApprovalDecision,
  AuditEvent,
  CaseFile,
  CaseSummary,
  Investigation,
  InvestigationCreate,
  InvestigationSummary,
  Note,
  Timeline,
  TimelineEntry,
} from "../types";
import { MOCK_ALERTS } from "./alerts";
import { MOCK_INCIDENTS, MOCK_NOTES } from "./incidents";
import { MOCK_INVESTIGATIONS, pickTemplate, replayAt, toSummary, type Replay } from "./investigations";
import { MOCK_APPROVALS, MOCK_AUDIT, MOCK_CASES } from "./cases";

export class NotFoundError extends Error {}
/** Same meaning as the backend's 409: the approval was already decided. */
export class ConflictError extends Error {}

export class MockStore {
  private alerts: Alert[] = structuredClone(MOCK_ALERTS);
  private incidents = structuredClone(MOCK_INCIDENTS);
  private notes: Note[] = structuredClone(MOCK_NOTES);
  private nextNoteId = Math.max(...MOCK_NOTES.map((n) => n.id)) + 1;
  private investigations: Investigation[] = structuredClone(MOCK_INVESTIGATIONS);
  private replays = new Map<number, { replay: Replay; body: InvestigationCreate }>();
  private nextInvestigationId = Math.max(...MOCK_INVESTIGATIONS.map((i) => i.id)) + 1;

  private approvals: Approval[] = structuredClone(MOCK_APPROVALS);
  private cases: CaseFile[] = structuredClone(MOCK_CASES);
  private audit: AuditEvent[] = structuredClone(MOCK_AUDIT);

  constructor(
    private now: () => string = () => new Date().toISOString(),
    private nowMs: () => number = () => Date.now(),
  ) {}

  approvalList(status?: Approval["status"]): Approval[] {
    return structuredClone(this.approvals.filter((a) => !status || a.status === status));
  }

  /** Like the backend: only a pending approval can be decided, and it is audited. */
  decide(id: string, decision: ApprovalDecision, actor: string): Approval {
    const approval = this.approvals.find((a) => a.id === id);
    if (!approval) throw new NotFoundError(`Approval ${id} not found.`);
    if (approval.status !== "pending") throw new ConflictError(`Approval ${id} was already ${approval.status}.`);
    approval.status = decision.decision;
    approval.decided_at = this.now();
    approval.decided_by = actor;
    approval.decision_note = decision.note || null;
    const inCase = this.cases.find((c) => c.id === approval.incident_id);
    const caseCopy = inCase?.approvals.find((a) => a.id === id);
    if (caseCopy) Object.assign(caseCopy, approval);
    this.audit.unshift({
      id: Math.max(0, ...this.audit.map((e) => e.id)) + 1,
      created_at: this.now(),
      actor,
      role: "admin",
      action: "approval.decide",
      target: id,
      detail: { decision: decision.decision, action: approval.action, target: approval.target },
    });
    return structuredClone(approval);
  }

  caseSummaries(): CaseSummary[] {
    return this.cases.map(({ id, title, status, severity, created_at, updated_at }) => ({
      id,
      title,
      status,
      severity,
      created_at,
      updated_at,
    }));
  }

  caseFile(id: string): CaseFile | null {
    const found = this.cases.find((c) => c.id === id);
    return found ? structuredClone(found) : null;
  }

  auditLog(limit = 50): AuditEvent[] {
    return structuredClone(this.audit.slice(0, limit));
  }

  newInvestigationId(): number {
    return this.nextInvestigationId;
  }

  /** Start a replay of a recorded investigation (see mock/investigations.ts). */
  startInvestigation(body: InvestigationCreate, id = this.newInvestigationId()): Investigation {
    if (!Number.isInteger(id) || this.investigation(id)) throw new ConflictError(`Investigation ${id} cannot be started.`);
    this.nextInvestigationId = Math.max(this.nextInvestigationId, id + 1);
    this.replays.set(id, { replay: { template: pickTemplate(body), startedAt: this.nowMs() }, body });
    return this.investigation(id)!;
  }

  investigation(id: number): Investigation | null {
    const running = this.replays.get(id);
    if (running) return replayAt(running.replay, id, running.body, this.nowMs() - running.replay.startedAt);
    const found = this.investigations.find((i) => i.id === id);
    return found ? structuredClone(found) : null;
  }

  investigationSummaries(): InvestigationSummary[] {
    const ids = [...this.investigations.map((i) => i.id), ...this.replays.keys()];
    return ids
      .map((id) => toSummary(this.investigation(id)!))
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id);
  }

  allAlerts(): Alert[] {
    return structuredClone(this.alerts);
  }

  alert(id: number): Alert | null {
    const found = this.alerts.find((a) => a.id === id);
    return found ? structuredClone(found) : null;
  }

  setAlertStatus(id: number, status: AlertStatus): Alert {
    const found = this.alerts.find((a) => a.id === id);
    if (!found) throw new NotFoundError(`Alert ${id} not found.`);
    found.status = status;
    return structuredClone(found);
  }

  incidentSummaries(): IncidentSummary[] {
    return this.incidents
      .map((i) => ({
        id: i.id,
        title: i.title,
        severity: i.severity,
        status: i.status,
        case_ref: i.case_ref,
        created_at: i.created_at,
        updated_at: i.updated_at,
        alert_count: this.alerts.filter((a) => a.incident_id === i.id).length,
      }))
      .sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || b.id - a.id);
  }

  incident(id: number): Incident | null {
    const row = this.incidents.find((i) => i.id === id);
    if (!row) return null;
    return structuredClone({
      ...row,
      alerts: this.alerts.filter((a) => a.incident_id === id),
      notes: this.notes
        .filter((n) => n.incident_id === id)
        .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at) || a.id - b.id),
    });
  }

  private addNoteRow(incident_id: number, kind: string, message: string, data = {}): Note {
    const note: Note = { id: this.nextNoteId++, incident_id, created_at: this.now(), kind, message, data };
    this.notes.push(note);
    return note;
  }

  updateIncident(id: number, update: IncidentUpdate): Incident {
    const row = this.incidents.find((i) => i.id === id);
    if (!row) throw new NotFoundError(`Incident ${id} not found.`);
    if (update.title != null) row.title = update.title;
    if (update.description != null) row.description = update.description;
    if (update.severity != null && update.severity !== row.severity) {
      this.addNoteRow(id, "severity_change", `Severity changed from ${row.severity} to ${update.severity}.`, {
        from: row.severity,
        to: update.severity,
      });
      row.severity = update.severity as Incident["severity"];
    }
    if (update.status != null && update.status !== row.status) {
      this.addNoteRow(id, "status_change", `Status changed from ${row.status} to ${update.status}.`, {
        from: row.status,
        to: update.status,
      });
      row.status = update.status as Incident["status"];
    }
    row.updated_at = this.now();
    return this.incident(id)!;
  }

  addNote(id: number, message: string): Note {
    const row = this.incidents.find((i) => i.id === id);
    if (!row) throw new NotFoundError(`Incident ${id} not found.`);
    row.updated_at = this.now();
    return structuredClone(this.addNoteRow(id, "comment", message));
  }

  /** Investigations add their result, their evidence and the attack steps they rebuilt. */
  private investigationEntries(incidentId: number): TimelineEntry[] {
    const linked = this.investigationSummaries()
      .filter((s) => s.incident_id === incidentId)
      .map((s) => this.investigation(s.id)!)
      .sort((a, b) => a.id - b.id);
    const entries: TimelineEntry[] = [];
    const seenEvents = new Set<string>();
    for (const inv of linked) {
      if (inv.finished_at) {
        entries.push({
          timestamp: inv.finished_at,
          kind: "investigation",
          title: `Investigation ${inv.id} ${inv.status}`,
          detail: inv.report?.summary ?? inv.error ?? "",
          source: `${inv.mode} runner`,
          ref_type: "investigation",
          ref_id: inv.id,
        });
      }
      for (const item of inv.evidence) {
        entries.push({
          timestamp: item.observed_at ?? item.collected_at,
          kind: "evidence",
          title: `${item.confidence} evidence from ${item.source_server}`,
          detail: item.summary,
          source: `${item.source_server}.${item.tool}`,
          ref_type: "evidence",
          ref_id: item.id,
        });
      }
      if (inv.status !== "completed") continue;
      for (const event of inv.report?.timeline ?? []) {
        const key = `${event.timestamp}|${event.description}`;
        if (seenEvents.has(key)) continue;
        seenEvents.add(key);
        entries.push({
          timestamp: event.timestamp,
          kind: "event",
          title: event.technique ? `${event.description} (${event.technique})` : event.description,
          detail: (event.record_ids ?? []).join(", ").slice(0, 500),
          source: event.source,
          ref_type: "investigation",
          ref_id: inv.id,
        });
      }
    }
    return entries;
  }

  /** Same merge rule as the backend's build_timeline. */
  timeline(id: number): Timeline | null {
    const incident = this.incident(id);
    if (!incident) return null;
    const entries: TimelineEntry[] = [
      ...incident.alerts.map((a) => ({
        timestamp: a.first_seen,
        kind: "alert" as const,
        title: `${a.rule} alert (${a.severity})`,
        detail: a.summary,
        source: a.source,
        ref_type: "alert",
        ref_id: a.id,
      })),
      ...incident.notes.map((n) => ({
        timestamp: n.created_at,
        kind: "note" as const,
        title: n.kind.replace(/_/g, " "),
        detail: n.message,
        source: n.kind === "comment" ? "analyst" : "sentinelx",
        ref_type: "note",
        ref_id: n.id,
      })),
      ...this.investigationEntries(id),
    ];
    entries.sort(
      (a, b) =>
        Date.parse(a.timestamp) - Date.parse(b.timestamp) ||
        a.kind.localeCompare(b.kind) ||
        a.ref_id - b.ref_id,
    );
    return { incident_id: id, entries };
  }
}

/**
 * An in-memory "database" for the mock API.
 *
 * It copies the backend's rules (src/sentinelx/backend/services.py) so the
 * dashboard behaves the same against the mock as against the real API: a
 * status change writes a note, the timeline merges alerts and notes, and so
 * on. Data resets when the dev server restarts.
 */

import type {
  Alert,
  AlertStatus,
  Incident,
  IncidentSummary,
  IncidentUpdate,
  Note,
  Timeline,
  TimelineEntry,
} from "../types";
import { MOCK_ALERTS } from "./alerts";
import { MOCK_INCIDENTS, MOCK_NOTES } from "./incidents";

export class NotFoundError extends Error {}

export class MockStore {
  private alerts: Alert[] = structuredClone(MOCK_ALERTS);
  private incidents = structuredClone(MOCK_INCIDENTS);
  private notes: Note[] = structuredClone(MOCK_NOTES);
  private nextNoteId = Math.max(...MOCK_NOTES.map((n) => n.id)) + 1;

  constructor(private now: () => string = () => new Date().toISOString()) {}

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

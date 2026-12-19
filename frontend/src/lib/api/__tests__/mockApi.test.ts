import { describe, expect, it } from "vitest";
import { alertIps } from "../alert-details";
import { MOCK_ALERTS } from "../mock/alerts";
import { MOCK_INCIDENTS } from "../mock/incidents";
import { createMockApi } from "../mock/mockApi";
import { MockStore } from "../mock/store";

const fixedNow = () => "2026-10-11T12:30:00Z";
const freshApi = () => createMockApi(new MockStore(fixedNow));

describe("mock data", () => {
  it("uses only documentation or private IP ranges", () => {
    const allowed = /^(10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/;
    for (const alert of MOCK_ALERTS) for (const ip of alertIps(alert)) expect(ip).toMatch(allowed);
  });

  it("links alerts only to incidents that exist", () => {
    const ids = new Set(MOCK_INCIDENTS.map((i) => i.id));
    for (const alert of MOCK_ALERTS) if (alert.incident_id) expect(ids).toContain(alert.incident_id);
  });

  it("has unique alert ids", () => {
    expect(new Set(MOCK_ALERTS.map((a) => a.id)).size).toBe(MOCK_ALERTS.length);
  });
});

describe("mock API", () => {
  it("lists alerts with summary counts of open alerts", async () => {
    const res = await freshApi().listAlerts();
    expect(res.total).toBe(MOCK_ALERTS.length);
    const open = MOCK_ALERTS.filter((a) => a.status !== "closed").length;
    expect(Object.values(res.openBySeverity).reduce((a, b) => a + b, 0)).toBe(open);
    expect(res.sources).toEqual(["anomaly_model", "detections", "threat_intel"]);
  });

  it("returns copies, so callers cannot change the stored data", async () => {
    const api = freshApi();
    const first = await api.getAlert(1001);
    first!.summary = "changed";
    expect((await api.getAlert(1001))!.summary).not.toBe("changed");
  });

  it("returns null for unknown records", async () => {
    const api = freshApi();
    expect(await api.getAlert(9999)).toBeNull();
    expect(await api.getIncident(9999)).toBeNull();
    expect(await api.getTimeline(9999)).toBeNull();
  });

  it("changes an alert's status", async () => {
    const api = freshApi();
    await api.updateAlertStatus(1010, "closed");
    expect((await api.getAlert(1010))!.status).toBe("closed");
  });

  it("counts each incident's alerts and filters incidents", async () => {
    const api = freshApi();
    const all = await api.listIncidents();
    const inc2001 = all.items.find((i) => i.id === 2001)!;
    expect(inc2001.alert_count).toBe(MOCK_ALERTS.filter((a) => a.incident_id === 2001).length);
    const critical = await api.listIncidents({ severity: ["critical"] });
    expect(critical.items.every((i) => i.severity === "critical")).toBe(true);
  });

  it("records a status change as a note, like the backend", async () => {
    const api = freshApi();
    const updated = await api.updateIncident(2003, { status: "investigating" });
    expect(updated.status).toBe("investigating");
    const last = updated.notes.at(-1)!;
    expect(last.kind).toBe("status_change");
    expect(last.message).toBe("Status changed from open to investigating.");
    expect(last.data).toEqual({ from: "open", to: "investigating" });
    expect(updated.updated_at).toBe(fixedNow());
  });

  it("writes no note when nothing changes", async () => {
    const api = freshApi();
    const before = (await api.getIncident(2003))!.notes.length;
    const after = await api.updateIncident(2003, { status: "open" });
    expect(after.notes.length).toBe(before);
  });

  it("adds analyst notes as comments", async () => {
    const api = freshApi();
    const note = await api.addNote(2002, "Blocked the IP at the gateway.");
    expect(note).toMatchObject({ incident_id: 2002, kind: "comment", created_at: fixedNow() });
  });

  it("builds a timeline of alerts and notes in time order", async () => {
    const timeline = (await freshApi().getTimeline(2001))!;
    const times = timeline.entries.map((e) => Date.parse(e.timestamp));
    expect(times).toEqual([...times].sort((a, b) => a - b));
    const alertEntry = timeline.entries.find((e) => e.kind === "alert" && e.ref_id === 1001)!;
    expect(alertEntry.title).toBe("brute_force alert (high)");
    const comment = timeline.entries.find((e) => e.title === "comment")!;
    expect(comment.source).toBe("analyst");
  });
});

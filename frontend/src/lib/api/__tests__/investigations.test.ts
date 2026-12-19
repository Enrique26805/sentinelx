import { describe, expect, it } from "vitest";
import { MOCK_INVESTIGATIONS, REPLAY_STEP_MS } from "../mock/investigations";
import { createMockApi } from "../mock/mockApi";
import { MockStore } from "../mock/store";
import { watchInvestigation } from "../sse";
import type { Investigation } from "../types";

/** A store whose clock we move by hand. */
function storeWithClock() {
  let now = Date.parse("2026-10-11T12:00:00Z");
  const store = new MockStore(() => new Date(now).toISOString(), () => now);
  return { store, api: createMockApi(store), advance: (ms: number) => (now += ms) };
}

const body = {
  mode: "engine" as const,
  request: "Investigate 203.0.113.45",
  target_ip: "203.0.113.45",
  target_user: null,
  incident_id: null,
  open_case: false,
};

describe("mock investigations", () => {
  it("come from a real backend run: completed cases have a verdict and a report", () => {
    const completed = MOCK_INVESTIGATIONS.filter((i) => i.status === "completed");
    expect(completed.length).toBeGreaterThan(0);
    for (const i of completed) {
      expect(i.verdict).not.toBeNull();
      expect(i.report?.summary).toBeTruthy();
    }
    expect(MOCK_INVESTIGATIONS.some((i) => i.status === "failed" && i.error)).toBe(true);
  });

  it("replay a new investigation step by step, then finish with a report", async () => {
    const { api, advance } = storeWithClock();
    const started = await api.startInvestigation(body);
    expect(started.status).toBe("queued");
    expect(started.steps).toHaveLength(0);

    advance(REPLAY_STEP_MS * 4);
    const running = (await api.getInvestigation(started.id))!;
    expect(running.status).toBe("running");
    expect(running.steps).toHaveLength(3);
    expect(running.report).toBeNull();

    advance(REPLAY_STEP_MS * 200);
    const done = (await api.getInvestigation(started.id))!;
    expect(done.status).toBe("completed");
    expect(done.report).not.toBeNull();
    expect(done.target_ip).toBe("203.0.113.45");
  });

  it("list new investigations first and filter by incident", async () => {
    const { api } = storeWithClock();
    const started = await api.startInvestigation({ ...body, incident_id: 2002 });
    const all = await api.listInvestigations();
    expect(all.items[0].id).toBe(started.id);
    const forIncident = await api.listInvestigations({ incidentId: 2001 });
    expect(forIncident.items.every((i) => i.incident_id === 2001)).toBe(true);
  });

  it("add investigation results to the incident timeline", async () => {
    const { api } = storeWithClock();
    const timeline = (await api.getTimeline(2001))!;
    const kinds = new Set(timeline.entries.map((e) => e.kind));
    expect(kinds).toEqual(new Set(["alert", "note", "investigation", "evidence", "event"]));
  });
});

describe("watchInvestigation (live progress events)", () => {
  it("sends each step and evidence item once, status changes, then end", async () => {
    const final = MOCK_INVESTIGATIONS.find((i) => i.status === "completed")!;
    // Three snapshots: running with 2 steps, running with 4, then finished.
    const snapshots: Investigation[] = [
      { ...final, status: "running", report: null, steps: final.steps.slice(0, 2), evidence: [] },
      { ...final, status: "running", report: null, steps: final.steps.slice(0, 4), evidence: final.evidence.slice(0, 1) },
      final,
    ];
    let call = 0;
    const messages: string[] = [];
    for await (const m of watchInvestigation(async () => snapshots[Math.min(call++, 2)], {
      sleep: async () => {},
    })) {
      messages.push(m.split("\n")[0]);
    }
    const count = (event: string) => messages.filter((m) => m === `event: ${event}`).length;
    expect(count("step")).toBe(final.steps.length);
    expect(count("evidence")).toBe(final.evidence.length);
    expect(count("status")).toBe(2); // running, then completed
    expect(messages.at(-1)).toBe("event: end");
  });

  it("stops when the investigation does not exist", async () => {
    const out: string[] = [];
    for await (const m of watchInvestigation(async () => null)) out.push(m);
    expect(out).toEqual([]);
  });
});

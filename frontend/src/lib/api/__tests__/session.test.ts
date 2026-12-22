import { randomBytes } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { createSessionApi, decodeLog, MAX_COOKIE_VALUE } from "../mock/session";

/** A browser: it keeps the cookie, and every request gets a brand new API, like a new server process. */
function browser() {
  let cookie: string | undefined;
  let now = Date.parse("2026-10-11T12:30:00Z");
  return {
    request: () => createSessionApi(cookie, (value) => (cookie = value), () => now),
    wait: (ms: number) => (now += ms),
    cookie: () => cookie,
    setCookie: (value: string) => (cookie = value),
  };
}

const target = { mode: "engine" as const, request: "", target_ip: "203.0.113.150", target_user: null, incident_id: null, open_case: false, planner: null };

describe("demo session", () => {
  it("finds a started investigation from another process, and it finishes", async () => {
    const b = browser();
    const { id } = await b.request().startInvestigation(target);
    expect((await b.request().getInvestigation(id))?.status).toBe("queued");
    b.wait(60_000);
    const done = await b.request().getInvestigation(id);
    expect(done?.status).toBe("completed");
    expect(done?.created_at).toBe("2026-10-11T12:30:00.000Z");
    expect((await b.request().startInvestigation(target)).id).toBe(id + 1);
  });

  it("keeps decisions, notes and status changes, with their original time", async () => {
    const b = browser();
    const [pending] = await b.request().listApprovals("pending");
    await b.request().decideApproval(pending.id, { decision: "approved", note: "ok" });
    await b.request().addNote(2001, "Checked the VPN logs.");
    await b.request().updateIncident(2003, { status: "contained" });
    await b.request().updateAlertStatus(1001, "closed");
    b.wait(5_000);

    const api = b.request();
    const decided = (await api.listApprovals("approved")).find((a) => a.id === pending.id);
    expect(decided).toMatchObject({ decision_note: "ok", decided_at: "2026-10-11T12:30:00.000Z" });
    expect((await api.getIncident(2001))?.notes.at(-1)?.message).toBe("Checked the VPN logs.");
    expect((await api.getIncident(2003))?.status).toBe("contained");
    expect((await api.getAlert(1001))?.status).toBe("closed");
    await expect(api.decideApproval(pending.id, { decision: "rejected", note: "no" })).rejects.toThrow(/already/);
  });

  it("keeps visitors apart", async () => {
    const [a, b] = [browser(), browser()];
    await a.request().addNote(2001, "Only for me.");
    expect(JSON.stringify(await b.request().getIncident(2001))).not.toContain("Only for me.");
  });

  it("forgets the oldest changes when the cookie is full, and keeps investigation ids", async () => {
    const b = browser();
    const text = (bytes: number) => randomBytes(bytes).toString("hex"); // random, so it barely compresses
    await b.request().addNote(2001, text(1200));
    const { id } = await b.request().startInvestigation(target);
    for (let i = 0; i < 4; i++) await b.request().addNote(2001, text(400));

    expect(b.cookie()!.length).toBeLessThanOrEqual(MAX_COOKIE_VALUE);
    expect(decodeLog(b.cookie()).map((c) => c.kind)).toEqual(["investigation", "note", "note", "note", "note"]);
    expect((await b.request().getInvestigation(id))?.id).toBe(id);
  });

  it("refuses a change that cannot fit, without applying it", async () => {
    const b = browser();
    const api = b.request();
    await expect(api.addNote(2001, randomBytes(3000).toString("base64"))).rejects.toThrow(/too long/);
    expect(b.cookie()).toBeUndefined();
    expect((await api.getIncident(2001))?.notes.at(-1)?.message).toMatch(/Requested approval/);
  });

  it("ignores a damaged or edited cookie", async () => {
    const pack = (value: unknown) => deflateRawSync(JSON.stringify(value)).toString("base64url");
    for (const value of ["garbage", pack({}), pack([null, { kind: "note" }, { at: 1, kind: "alert", id: 9, status: "x" }]), pack("x".repeat(1e6))]) {
      const b = browser();
      b.setCookie(value);
      expect((await b.request().listIncidents()).total).toBe(4);
      expect((await b.request().listInvestigations()).total).toBeGreaterThan(0);
    }
  });
});

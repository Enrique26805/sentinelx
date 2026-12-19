/**
 * Runs the HTTP client against a real, running backend. Skipped unless
 * SENTINELX_IT_API_URL is set, because CI's frontend job has no backend:
 *
 *   SENTINELX_IT_API_URL=http://127.0.0.1:8000 npm test
 *
 * The backend needs at least one imported alert (POST /api/v1/alerts/import).
 */

import { describe, expect, it } from "vitest";
import { createHttpApi } from "../http";

const url = process.env.SENTINELX_IT_API_URL;
/** Optional: an admin key, to test approval decisions (SENTINELX_IT_ADMIN_KEY). */
const adminKey = process.env.SENTINELX_IT_ADMIN_KEY;
/** Optional: the key to use for everything else, if the backend requires keys. */
const key = process.env.SENTINELX_IT_API_KEY;

describe.skipIf(!url)("HTTP client against a live backend", () => {
  const api = createHttpApi(url ?? "http://unused", fetch, key);

  it("reports healthy", async () => {
    expect((await api.health()).status).toBe("ok");
  });

  it("lists alerts in the contract's shape", async () => {
    const list = await api.listAlerts();
    expect(list.total).toBeGreaterThan(0);
    const alert = list.items[0];
    expect(typeof alert.id).toBe("number");
    expect(Array.isArray(alert.techniques)).toBe(true);
  });

  it("changes an alert's status and changes it back", async () => {
    const [alert] = (await api.listAlerts()).items;
    const original = alert.status;
    const changed = await api.updateAlertStatus(alert.id, original === "closed" ? "new" : "closed");
    expect(changed.status).not.toBe(original);
    await api.updateAlertStatus(alert.id, original);
  });

  it("returns null for a missing incident", async () => {
    expect(await api.getIncident(987654321)).toBeNull();
  });

  it("runs an engine investigation to completion", { timeout: 60_000 }, async () => {
    const started = await api.startInvestigation({
      mode: "engine",
      request: "Integration test: 203.0.113.45",
      target_ip: "203.0.113.45",
      target_user: null,
      incident_id: null,
      open_case: false,
    });
    expect(started.status).toBe("queued");
    let current = started;
    for (let i = 0; i < 100 && !["completed", "failed"].includes(current.status); i++) {
      await new Promise((r) => setTimeout(r, 500));
      current = (await api.getInvestigation(started.id))!;
    }
    expect(current.status).toBe("completed");
    expect(current.report?.summary).toBeTruthy();
    expect(current.steps.length).toBeGreaterThan(0);
  });

  it.skipIf(!adminKey)("decides a pending approval once, and refuses a second decision", async () => {
    const admin = createHttpApi(url!, fetch, adminKey);
    const [pending] = await admin.listApprovals("pending");
    if (!pending) return; // nothing to decide on this backend
    const decided = await admin.decideApproval(pending.id, { decision: "rejected", note: "Integration test" });
    expect(decided.status).toBe("rejected");
    await expect(admin.decideApproval(pending.id, { decision: "approved", note: "" })).rejects.toMatchObject({
      status: 409,
    });
  });
});

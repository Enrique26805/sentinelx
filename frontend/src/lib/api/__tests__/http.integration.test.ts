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

describe.skipIf(!url)("HTTP client against a live backend", () => {
  const api = createHttpApi(url ?? "http://unused");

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
});

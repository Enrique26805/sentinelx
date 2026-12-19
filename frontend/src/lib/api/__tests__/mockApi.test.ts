import { describe, expect, it } from "vitest";
import { MOCK_ALERTS } from "../mock/alerts";
import { mockApi } from "../mock/mockApi";

describe("mockApi", () => {
  it("lists alerts with summary counts of open alerts", async () => {
    const res = await mockApi.listAlerts();
    expect(res.total).toBe(MOCK_ALERTS.length);
    const open = MOCK_ALERTS.filter((a) => a.status !== "closed").length;
    expect(Object.values(res.openBySeverity).reduce((a, b) => a + b, 0)).toBe(open);
  });

  it("returns copies, so callers cannot change the mock data", async () => {
    const first = await mockApi.getAlert("ALR-1001");
    first!.title = "changed";
    const second = await mockApi.getAlert("ALR-1001");
    expect(second!.title).not.toBe("changed");
  });

  it("returns null for an unknown alert", async () => {
    expect(await mockApi.getAlert("ALR-9999")).toBeNull();
  });

  it("uses only documentation or private IP ranges", () => {
    const allowed = /^(10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/;
    for (const alert of MOCK_ALERTS) {
      for (const ip of alert.entities.ips) expect(ip).toMatch(allowed);
    }
  });
});

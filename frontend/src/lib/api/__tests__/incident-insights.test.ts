import { describe, expect, it } from "vitest";
import { involvedEntities, techniquesByTactic } from "../incident-insights";
import { MOCK_ALERTS } from "../mock/alerts";

const inc2001 = MOCK_ALERTS.filter((a) => a.incident_id === 2001);

describe("incident insights", () => {
  it("groups techniques by tactic in attack order, without duplicates", () => {
    const groups = techniquesByTactic(inc2001);
    const tactics = groups.map((g) => g.tactic);
    expect(tactics.indexOf("Initial Access")).toBeLessThan(tactics.indexOf("Exfiltration"));
    const ids = groups.flatMap((g) => g.techniques.map((t) => t.id));
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toContain("T1567.002");
  });

  it("collects the users, IPs and hosts involved", () => {
    const entities = involvedEntities(inc2001);
    expect(entities.users).toEqual(["jsmith"]);
    expect(entities.ips).toContain("203.0.113.45");
    expect(entities.hosts).toContain("WS-001");
  });
});

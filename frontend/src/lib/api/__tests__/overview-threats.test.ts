import { describe, expect, it, vi } from "vitest";
import { createHttpApi } from "../http";
import { MOCK_ALERTS } from "../mock/alerts";
import { MOCK_ANOMALIES, mockLookup } from "../mock/threats";
import { alertsPerDay, kpis, tacticCounts, topEntities } from "../overview";
import { intelExtras, normalizeIntel, validateIndicator } from "../threats";

describe("overview numbers", () => {
  it("counts alerts per UTC day for the week ending on the newest alert", () => {
    const days = alertsPerDay(MOCK_ALERTS);
    expect(days).toHaveLength(7);
    expect(days.at(-1)!.day).toBe("2026-10-10");
    expect(days.reduce((sum, d) => sum + d.total, 0)).toBe(
      MOCK_ALERTS.filter((a) => a.first_seen >= "2026-10-04" && a.first_seen < "2026-10-11").length,
    );
    const oct7 = days.find((d) => d.day === "2026-10-07")!;
    expect(oct7.bySeverity.critical).toBe(2);
  });

  it("ranks the most alerted entities among open alerts", () => {
    const top = topEntities(MOCK_ALERTS);
    const jsmith = MOCK_ALERTS.filter((a) => a.status !== "closed" && a.users.includes("jsmith")).length;
    expect(top[0]).toEqual({ value: "jsmith", kind: "user", count: jsmith });
    expect(top.length).toBeLessThanOrEqual(6);
  });

  it("orders tactics the way an attack unfolds", () => {
    const tactics = tacticCounts(MOCK_ALERTS).map((t) => t.tactic);
    expect(tactics.indexOf("Initial Access")).toBeLessThan(tactics.indexOf("Exfiltration"));
  });

  it("computes headline numbers", () => {
    const k = kpis(MOCK_ALERTS, [], []);
    expect(k.openAlerts).toBe(MOCK_ALERTS.filter((a) => a.status !== "closed").length);
    expect(k.untriagedAlerts).toBe(MOCK_ALERTS.filter((a) => a.status === "new").length);
  });
});

describe("threat intelligence", () => {
  it("validates indicator formats before looking them up", () => {
    expect(validateIndicator("ip", "203.0.113.150")).toBeNull();
    expect(validateIndicator("ip", "999.1.1.1")).toMatch(/IPv4/);
    expect(validateIndicator("domain", "invoice-portal.example")).toBeNull();
    expect(validateIndicator("sha256", "abc")).toMatch(/64/);
    expect(validateIndicator("cve", "CVE-2021-44228")).toBeNull();
    expect(validateIndicator("cve", "log4shell")).toMatch(/CVE id/);
  });

  it("looks up recorded answers and normalises CVE results", () => {
    expect(mockLookup("ip", "203.0.113.150")).toMatchObject({ found: true, label: "malicious", confidence: 95 });
    const cve = mockLookup("cve", "cve-2021-44228");
    expect(cve).toMatchObject({ found: true, label: "known_exploited" });
    expect(intelExtras(cve).product).toBe("Log4j2");
  });

  it("never calls an unknown indicator safe", () => {
    const result = mockLookup("ip", "198.51.100.250");
    expect(result.found).toBe(false);
    expect(result.label).toBe("unknown");
    expect(result.reason).toMatch(/does not mean/);
  });

  it("keeps extra fields the source sends", () => {
    const r = normalizeIntel("domain", "x.example", { found: true, label: "malicious", resolves_to: "203.0.113.150" });
    expect(intelExtras(r)).toEqual({ resolves_to: "203.0.113.150" });
  });

  it("treats a backend without these endpoints as 'not offered' (null)", async () => {
    const api = createHttpApi(
      "http://api.test",
      vi.fn(async () => new Response(JSON.stringify({ detail: "Not Found" }), { status: 404 })) as typeof fetch,
    );
    expect(await api.getAnomalies()).toBeNull();
    expect(await api.lookupIndicator("ip", "203.0.113.150")).toBeNull();
  });

  it("has anomaly windows above the threshold, from the real model", () => {
    expect(MOCK_ANOMALIES.windows.length).toBeGreaterThan(0);
    for (const w of MOCK_ANOMALIES.windows) {
      expect(w.is_anomaly).toBe(true);
      expect(w.anomaly_score).toBeGreaterThanOrEqual(MOCK_ANOMALIES.threshold);
    }
  });
});

import { describe, expect, it } from "vitest";
import { filterAlerts, parseAlertQuery, parseId, sortAlerts } from "../filters";
import { MOCK_ALERTS } from "../mock/alerts";
import { alertQueryToSearch } from "../query-string";

describe("filterAlerts", () => {
  it("keeps only the chosen severities", () => {
    const result = filterAlerts(MOCK_ALERTS, { severity: ["critical"] });
    expect(result.length).toBeGreaterThan(0);
    expect(result.every((a) => a.severity === "critical")).toBe(true);
  });

  it("combines filters with AND", () => {
    const result = filterAlerts(MOCK_ALERTS, { severity: ["high"], status: ["new"] });
    expect(result.every((a) => a.severity === "high" && a.status === "new")).toBe(true);
  });

  it("searches users, IPs, hosts, ids and ATT&CK ids, ignoring case", () => {
    expect(filterAlerts(MOCK_ALERTS, { search: "203.0.113.77" }).map((a) => a.id)).toEqual([1007, 1008]);
    expect(filterAlerts(MOCK_ALERTS, { search: "ws-004" }).length).toBe(3);
    expect(filterAlerts(MOCK_ALERTS, { search: "t1567.002" }).map((a) => a.id)).toEqual([1006]);
    expect(filterAlerts(MOCK_ALERTS, { search: "alr-1013" }).map((a) => a.id)).toEqual([1013]);
  });

  it("returns everything for an empty query", () => {
    expect(filterAlerts(MOCK_ALERTS, {})).toHaveLength(MOCK_ALERTS.length);
  });
});

describe("sortAlerts", () => {
  it("puts the worst severity first by default, newest first within a severity", () => {
    const sorted = sortAlerts(MOCK_ALERTS);
    expect(sorted[0].severity).toBe("critical");
    expect(sorted.at(-1)?.severity).toBe("low");
    const criticals = sorted.filter((a) => a.severity === "critical");
    const times = criticals.map((a) => Date.parse(a.first_seen));
    expect(times).toEqual([...times].sort((a, b) => b - a));
  });

  it("does not change the input array", () => {
    const before = MOCK_ALERTS.map((a) => a.id);
    sortAlerts(MOCK_ALERTS, "oldest");
    expect(MOCK_ALERTS.map((a) => a.id)).toEqual(before);
  });
});

describe("parseAlertQuery", () => {
  it("reads comma-separated lists and ignores unknown values", () => {
    const query = parseAlertQuery({ severity: "critical,bogus,high", status: "new", sort: "oldest" });
    expect(query.severity).toEqual(["critical", "high"]);
    expect(query.status).toEqual(["new"]);
    expect(query.sort).toBe("oldest");
  });

  it("falls back to severity sort for an unknown sort", () => {
    expect(parseAlertQuery({ sort: "drop table" }).sort).toBe("severity");
  });

  it("round-trips through the URL", () => {
    const query = parseAlertQuery({ severity: "high", source: "anomaly_model", q: "jsmith" });
    expect(query.source).toEqual(["anomaly_model"]);
    const search = new URLSearchParams(alertQueryToSearch(query));
    expect(parseAlertQuery(Object.fromEntries(search))).toEqual(query);
  });
});

describe("parseId", () => {
  it("accepts only plain positive numbers", () => {
    expect(parseId("2001")).toBe(2001);
    expect(parseId("2001abc")).toBeNull();
    expect(parseId("-1")).toBeNull();
    expect(parseId(undefined)).toBeNull();
  });
});

describe("parseAlertQuery sources", () => {
  it("drops source values with unexpected characters", () => {
    expect(parseAlertQuery({ source: "detections,<script>" }).source).toEqual(["detections"]);
  });
});

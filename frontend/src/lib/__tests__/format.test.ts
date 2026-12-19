import { describe, expect, it } from "vitest";
import { formatAge, formatDateTime, labelFor } from "../format";

describe("format", () => {
  const asOf = "2026-10-11T12:00:00Z";

  it("formats ages relative to when the data was read", () => {
    expect(formatAge("2026-10-11T11:59:30Z", asOf)).toBe("30s ago");
    expect(formatAge("2026-10-11T11:15:00Z", asOf)).toBe("45m ago");
    expect(formatAge("2026-10-11T02:00:00Z", asOf)).toBe("10h ago");
    expect(formatAge("2026-10-07T12:00:00Z", asOf)).toBe("4d ago");
  });

  it("never shows a negative age", () => {
    expect(formatAge("2026-10-12T00:00:00Z", asOf)).toBe("0s ago");
  });

  it("shows times in UTC", () => {
    expect(formatDateTime("2026-10-07T20:44:00Z")).toBe("07 Oct, 20:44 UTC");
  });

  it("labels enum values", () => {
    expect(labelFor("anomaly_model")).toBe("Anomaly model");
    expect(labelFor("password_spray")).toBe("Password spray");
  });
});

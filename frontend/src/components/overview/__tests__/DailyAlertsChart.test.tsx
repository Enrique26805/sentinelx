import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MOCK_ALERTS } from "@/lib/api/mock/alerts";
import { alertsPerDay } from "@/lib/api/overview";
import { DailyAlertsChart } from "../DailyAlertsChart";

describe("DailyAlertsChart", () => {
  it("has an accessible table with one row per day", () => {
    const days = alertsPerDay(MOCK_ALERTS);
    render(<DailyAlertsChart days={days} />);
    const table = screen.getByRole("table", { name: "Alerts per day (UTC)" });
    expect(table.querySelectorAll("tbody tr")).toHaveLength(7);
  });

  it("says when there is nothing to chart", () => {
    render(<DailyAlertsChart days={[]} />);
    expect(screen.getByText("No alerts yet.")).toBeInTheDocument();
  });
});

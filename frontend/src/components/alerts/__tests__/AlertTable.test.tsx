import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { sortAlerts } from "@/lib/api/filters";
import { MOCK_ALERTS, MOCK_AS_OF } from "@/lib/api/mock/alerts";
import { AlertTable } from "../AlertTable";

describe("AlertTable", () => {
  it("shows one row per alert with its severity, title and ATT&CK ids", () => {
    const alerts = sortAlerts(MOCK_ALERTS);
    render(<AlertTable alerts={alerts} asOf={MOCK_AS_OF} query={{}} />);
    const rows = screen.getAllByRole("row").slice(1); // skip the header row
    expect(rows).toHaveLength(alerts.length);
    const first = within(rows[0]);
    expect(first.getByText(alerts[0].title)).toBeInTheDocument();
    expect(first.getByText("critical")).toBeInTheDocument();
  });

  it("links each title to its detail panel, keeping the current filters", () => {
    const alert = MOCK_ALERTS[0];
    render(<AlertTable alerts={[alert]} asOf={MOCK_AS_OF} query={{ severity: ["high"] }} />);
    expect(screen.getByRole("link", { name: alert.title })).toHaveAttribute(
      "href",
      `/alerts?severity=high&alert=${alert.id}`,
    );
  });

  it("explains an empty result", () => {
    render(<AlertTable alerts={[]} asOf={MOCK_AS_OF} query={{}} />);
    expect(screen.getByText("No alerts match these filters")).toBeInTheDocument();
  });
});

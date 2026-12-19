import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { TimelineEntry } from "@/lib/api/types";
import { Timeline, groupByDay } from "../Timeline";

const entries: TimelineEntry[] = [
  {
    timestamp: "2026-10-07T20:44:00Z",
    kind: "alert",
    title: "brute_force alert (high)",
    detail: "Brute force against jsmith",
    source: "detections",
    ref_type: "alert",
    ref_id: 1001,
  },
  {
    timestamp: "2026-10-08T03:15:00Z",
    kind: "note",
    title: "status change",
    detail: "Status changed from open to investigating.",
    source: "sentinelx",
    ref_type: "note",
    ref_id: 5001,
  },
];

describe("Timeline", () => {
  it("groups entries by UTC day", () => {
    const groups = groupByDay(entries);
    expect(groups.map(([day]) => day)).toEqual(["Wed, 07 Oct 2026", "Thu, 08 Oct 2026"]);
  });

  it("shows alerts with a link and notes with a readable label", () => {
    render(<Timeline entries={entries} />);
    expect(screen.getByRole("link", { name: "ALR-1001" })).toHaveAttribute("href", "/alerts?alert=1001");
    expect(screen.getByText("Status change")).toBeInTheDocument();
    expect(screen.getByText("20:44:00")).toBeInTheDocument();
  });

  it("shows several attack events from the same investigation", () => {
    const events: TimelineEntry[] = ["RDP logon to WS-001 (T1021.001)", "Encoded PowerShell (T1059.001)"].map(
      (title, i) => ({
        timestamp: `2026-10-07T20:5${i}:00Z`,
        kind: "event",
        title,
        detail: "",
        source: "endpoint",
        ref_type: "investigation",
        ref_id: 7,
      }),
    );
    render(<Timeline entries={events} />);
    expect(screen.getByText("RDP logon to WS-001 (T1021.001)")).toBeInTheDocument();
    expect(screen.getByText("Encoded PowerShell (T1059.001)")).toBeInTheDocument();
  });

  it("says when there is nothing yet", () => {
    render(<Timeline entries={[]} />);
    expect(screen.getByText("Nothing has happened yet.")).toBeInTheDocument();
  });
});

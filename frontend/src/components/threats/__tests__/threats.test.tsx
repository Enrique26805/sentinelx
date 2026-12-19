import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MOCK_ANOMALIES, mockLookup } from "@/lib/api/mock/threats";
import { AnomalyTable } from "../AnomalyTable";
import { IntelResultCard } from "../IntelLookup";

describe("threat components", () => {
  it("AnomalyTable explains each window and links to an investigation", () => {
    render(<AnomalyTable report={MOCK_ANOMALIES} />);
    expect(screen.getAllByRole("row")).toHaveLength(MOCK_ANOMALIES.windows.length + 1);
    const first = screen.getAllByRole("link", { name: "Investigate" })[0];
    expect(first.getAttribute("href")).toContain("ip=203.0.113.45");
    expect(screen.getAllByText(/failed login attempts/).length).toBeGreaterThan(0);
  });

  it("IntelResultCard shows the label, reason and that the data is simulated", () => {
    render(<IntelResultCard result={mockLookup("ip", "203.0.113.150")} />);
    expect(screen.getByText("Malicious")).toBeInTheDocument();
    expect(screen.getByText(/command-and-control server/)).toBeInTheDocument();
    expect(screen.getByText(/simulated data/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Investigate this IP" })).toBeInTheDocument();
  });
});

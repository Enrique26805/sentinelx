import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AlertFilters } from "../AlertFilters";

const replace = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace }) }));

describe("AlertFilters", () => {
  beforeEach(() => replace.mockClear());

  it("writes a severity filter into the URL", async () => {
    render(<AlertFilters query={{}} sources={["detections"]} />);
    await userEvent.click(screen.getByRole("button", { name: "critical" }));
    expect(replace).toHaveBeenCalledWith("/alerts?severity=critical", { scroll: false });
  });

  it("removes a filter that is already on", async () => {
    render(<AlertFilters query={{ severity: ["critical", "high"] }} sources={["detections"]} />);
    await userEvent.click(screen.getByRole("button", { name: "critical" }));
    expect(replace).toHaveBeenCalledWith("/alerts?severity=high", { scroll: false });
  });

  it("searches after the analyst stops typing", async () => {
    render(<AlertFilters query={{}} sources={["detections"]} />);
    await userEvent.type(screen.getByRole("searchbox"), "jsmith");
    await vi.waitFor(() =>
      expect(replace).toHaveBeenCalledWith("/alerts?q=jsmith", { scroll: false }),
    );
    expect(replace).toHaveBeenCalledTimes(1);
  });
});

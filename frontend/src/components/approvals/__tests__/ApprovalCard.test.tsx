import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MOCK_APPROVALS } from "@/lib/api/mock/cases";

vi.mock("@/app/actions", () => ({ decideApproval: vi.fn() }));
const { ApprovalCard } = await import("../ApprovalCard");

const pending = MOCK_APPROVALS.find((a) => a.status === "pending")!;
const approved = MOCK_APPROVALS.find((a) => a.status === "approved")!;

describe("ApprovalCard", () => {
  it("offers approve and reject to an admin", () => {
    render(<ApprovalCard approval={pending} canDecide incidentId={2001} />);
    expect(screen.getByRole("button", { name: /Approve/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Reject/ })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: `Case ${pending.incident_id}` })).toHaveAttribute("href", "/incidents/2001");
  });

  it("explains why a lower role cannot decide", () => {
    render(<ApprovalCard approval={pending} canDecide={false} />);
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
    expect(screen.getByText(/Only an admin can decide/)).toBeInTheDocument();
  });

  it("shows who decided and their note", () => {
    render(<ApprovalCard approval={approved} canDecide />);
    expect(screen.getByText(/Approved by lead/)).toBeInTheDocument();
    expect(screen.getByText(/Blocked at the VPN gateway/)).toBeInTheDocument();
  });
});

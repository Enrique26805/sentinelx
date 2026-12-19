import { describe, expect, it } from "vitest";
import { createMockApi } from "../mock/mockApi";
import { MockStore } from "../mock/store";
import { hasRole } from "../types";

const freshApi = () => createMockApi(new MockStore(() => "2026-10-11T12:30:00Z"));

describe("approvals (mock)", () => {
  it("lists pending approvals recorded from the backend", async () => {
    const pending = await freshApi().listApprovals("pending");
    expect(pending.length).toBeGreaterThan(0);
    expect(pending.every((a) => a.status === "pending")).toBe(true);
  });

  it("records a decision once, in the case file and the audit log", async () => {
    const api = freshApi();
    const [first] = await api.listApprovals("pending");
    const decided = await api.decideApproval(first.id, { decision: "approved", note: "Done by IT" });
    expect(decided).toMatchObject({ status: "approved", decided_by: "demo-admin", decision_note: "Done by IT" });
    expect(decided.decided_at).toBe("2026-10-11T12:30:00Z");

    const caseFile = await api.getCase(first.incident_id);
    expect(caseFile!.approvals.find((a) => a.id === first.id)!.status).toBe("approved");
    const [latest] = (await api.listAudit())!;
    expect(latest).toMatchObject({ action: "approval.decide", target: first.id });

    await expect(api.decideApproval(first.id, { decision: "rejected", note: "x" })).rejects.toThrow(/already/);
  });

  it("orders roles viewer < analyst < admin", () => {
    expect(hasRole("admin", "admin")).toBe(true);
    expect(hasRole("analyst", "admin")).toBe(false);
    expect(hasRole("analyst", "viewer")).toBe(true);
  });

  it("links recorded cases to mock incidents", async () => {
    const api = freshApi();
    const incident = await api.getIncident(2001);
    expect(incident!.case_ref).toBe("INC-0001");
    expect(await api.getCase("INC-0001")).not.toBeNull();
  });
});

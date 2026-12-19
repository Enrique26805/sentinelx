import { beforeEach, describe, expect, it, vi } from "vitest";

const decideApi = vi.fn();
vi.mock("@/lib/api", () => ({ getApi: async () => ({ decideApproval: decideApi }) }));
vi.mock("next/cache", () => ({ refresh: vi.fn(), revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({ redirect: vi.fn() }));

const { decideApproval } = await import("../actions");
const initial = { error: null, done: false };

function form(fields: Record<string, string>) {
  const data = new FormData();
  for (const [k, v] of Object.entries(fields)) data.set(k, v);
  return data;
}

describe("decideApproval (Server Action)", () => {
  beforeEach(() => decideApi.mockReset());

  it("rejects malformed ids and decisions without calling the API", async () => {
    expect((await decideApproval("../etc", initial, form({ decision: "approved" }))).error).toBe("Unknown approval.");
    expect((await decideApproval("APR-0001", initial, form({ decision: "maybe" }))).error).toMatch(/approve or reject/);
    expect(decideApi).not.toHaveBeenCalled();
  });

  it("needs a reason to reject", async () => {
    expect((await decideApproval("APR-0001", initial, form({ decision: "rejected" }))).error).toMatch(/why/);
  });

  it("sends the decision and reports success", async () => {
    decideApi.mockResolvedValue({});
    const state = await decideApproval("APR-0001", initial, form({ decision: "approved", note: " ok " }));
    expect(state).toEqual({ error: null, done: true });
    expect(decideApi).toHaveBeenCalledWith("APR-0001", { decision: "approved", note: "ok" });
  });

  it("explains a refusal for a non-admin key and an already-decided approval", async () => {
    decideApi.mockRejectedValueOnce(Object.assign(new Error("Forbidden"), { status: 403 }));
    expect((await decideApproval("APR-0001", initial, form({ decision: "approved" }))).error).toMatch(/Only an admin/);
    decideApi.mockRejectedValueOnce(Object.assign(new Error("Conflict"), { status: 409 }));
    expect((await decideApproval("APR-0001", initial, form({ decision: "approved" }))).error).toMatch(/already decided/);
  });
});

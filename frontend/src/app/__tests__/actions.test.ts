import { beforeEach, describe, expect, it, vi } from "vitest";

const startInvestigationApi = vi.fn(async (body: unknown) => ({ id: 42, ...(body as object) }));
vi.mock("@/lib/api", () => ({ getApi: async () => ({ startInvestigation: startInvestigationApi }) }));
vi.mock("next/cache", () => ({ refresh: vi.fn(), revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: (url: string) => {
    throw new Error(`REDIRECT ${url}`);
  },
}));

const { startInvestigation } = await import("../actions");

function form(fields: Record<string, string>) {
  const data = new FormData();
  for (const [k, v] of Object.entries(fields)) data.set(k, v);
  return data;
}

describe("startInvestigation (Server Action)", () => {
  beforeEach(() => startInvestigationApi.mockClear());

  it("needs at least a target or a request", async () => {
    expect(await startInvestigation({ error: null }, form({}))).toEqual({
      error: "Give a target IP, a username, or describe what to investigate.",
    });
  });

  it("rejects an invalid IP and an odd username before calling the API", async () => {
    expect((await startInvestigation({ error: null }, form({ target_ip: "999.1.1.1" }))).error).toMatch(
      /not a valid IP/,
    );
    expect((await startInvestigation({ error: null }, form({ target_user: "bob; rm -rf" }))).error).toMatch(
      /Usernames/,
    );
    expect(startInvestigationApi).not.toHaveBeenCalled();
  });

  it("starts the investigation and opens its page", async () => {
    await expect(
      startInvestigation(
        { error: null },
        form({ target_ip: "203.0.113.45", target_user: "jsmith", incident_id: "2001", mode: "engine" }),
      ),
    ).rejects.toThrow("REDIRECT /investigations/42");
    expect(startInvestigationApi).toHaveBeenCalledWith({
      mode: "engine",
      request: "",
      target_ip: "203.0.113.45",
      target_user: "jsmith",
      incident_id: 2001,
      open_case: false,
      planner: null,
    });
  });
});

describe("startInvestigation planner", () => {
  it("sends the chosen planner in agent mode only", async () => {
    await startInvestigation({ error: null }, form({ target_ip: "203.0.113.77", mode: "agent", planner: "ollama" })).catch(
      () => {},
    );
    expect(startInvestigationApi).toHaveBeenLastCalledWith(expect.objectContaining({ mode: "agent", planner: "ollama" }));
  });
});

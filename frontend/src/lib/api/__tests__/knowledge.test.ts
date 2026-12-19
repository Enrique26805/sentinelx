import { describe, expect, it, vi } from "vitest";
import { createHttpApi } from "../http";
import { MOCK_MCP_SERVERS, MOCK_MCP_TOOLS, mockSearchKnowledge } from "../mock/knowledge";

describe("knowledge search (mock)", () => {
  it("ranks passages that share words with the question, with citations", () => {
    const result = mockSearchKnowledge("password spraying false positives", 3);
    expect(result.count).toBeGreaterThan(0);
    expect(result.results[0].rank).toBe(1);
    expect(result.results[0].citation.doc_id).toBeTruthy();
    expect(result.notice).toMatch(/not evidence/);
    const scores = result.results.map((r) => r.score);
    expect(scores).toEqual([...scores].sort((a, b) => b - a));
  });

  it("returns nothing for words the corpus doesn't contain", () => {
    expect(mockSearchKnowledge("zzzqqq").count).toBe(0);
  });
});

describe("MCP registry (mock)", () => {
  it("lists the seven servers and tools with permission classes", () => {
    expect(MOCK_MCP_SERVERS).toHaveLength(7);
    expect(new Set(MOCK_MCP_TOOLS.map((t) => t.permission_class))).toContain("read");
  });
});

describe("HTTP client: knowledge and MCP endpoints", () => {
  it("passes the question as a query parameter", async () => {
    const fetchMock = vi.fn<(url: string | URL | Request, init?: RequestInit) => Promise<Response>>(
      async () => new Response(JSON.stringify({ query: "q", notice: "", count: 0, results: [] })),
    );
    await createHttpApi("http://api.test", fetchMock as typeof fetch).searchKnowledge("brute force & spray", 4);
    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/api/v1/knowledge/search");
    expect(url.searchParams.get("q")).toBe("brute force & spray");
    expect(url.searchParams.get("limit")).toBe("4");
  });

  it("treats missing endpoints on an older backend as not offered", async () => {
    const api = createHttpApi(
      "http://api.test",
      vi.fn(async () => new Response("{}", { status: 404 })) as typeof fetch,
    );
    expect(await api.searchKnowledge("x")).toBeNull();
    expect(await api.listMcpServers()).toBeNull();
  });
});

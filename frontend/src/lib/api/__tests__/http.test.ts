import { describe, expect, it, vi } from "vitest";
import { ApiError, createHttpApi } from "../http";
import { MOCK_ALERTS } from "../mock/alerts";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("HTTP API client", () => {
  it("reads every page of alerts and filters them on the dashboard's server", async () => {
    const pages = [MOCK_ALERTS.slice(0, 10), MOCK_ALERTS.slice(10)];
    const fetchMock = vi.fn(async (url: string | URL | Request) => {
      const offset = Number(new URL(String(url)).searchParams.get("offset"));
      const items = offset === 0 ? pages[0] : pages[1];
      return jsonResponse({ items, total: MOCK_ALERTS.length, limit: 10, offset });
    });
    const api = createHttpApi("http://api.test/", fetchMock as typeof fetch);
    const res = await api.listAlerts({ severity: ["critical"] });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(String(fetchMock.mock.calls[0][0])).toBe("http://api.test/api/v1/alerts?limit=200&offset=0");
    expect(res.items.every((a) => a.severity === "critical")).toBe(true);
    expect(res.total).toBe(MOCK_ALERTS.filter((a) => a.severity === "critical").length);
  });

  it("turns a 404 into null for single records", async () => {
    const api = createHttpApi(
      "http://api.test",
      vi.fn(async () => jsonResponse({ detail: "Incident 9 not found." }, 404)) as typeof fetch,
    );
    expect(await api.getIncident(9)).toBeNull();
  });

  it("raises other errors with the backend's message", async () => {
    const api = createHttpApi(
      "http://api.test",
      vi.fn(async () => jsonResponse({ detail: "Database unavailable" }, 503)) as typeof fetch,
    );
    await expect(api.getIncident(1)).rejects.toThrow(ApiError);
    await expect(api.getIncident(1)).rejects.toThrow("Database unavailable");
  });

  it("sends status changes as JSON PATCH requests", async () => {
    const fetchMock = vi.fn<(url: string | URL | Request, init?: RequestInit) => Promise<Response>>(
      async () => jsonResponse(MOCK_ALERTS[0]),
    );
    const api = createHttpApi("http://api.test", fetchMock as typeof fetch);
    await api.updateAlertStatus(1001, "closed");
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("http://api.test/api/v1/alerts/1001");
    expect(init?.method).toBe("PATCH");
    expect(init?.body).toBe(JSON.stringify({ status: "closed" }));
    expect((init?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
  });

  it("sends the API key as a header when one is configured", async () => {
    const fetchMock = vi.fn<(url: string | URL | Request, init?: RequestInit) => Promise<Response>>(
      async () => jsonResponse({ name: "enrique", role: "admin", authenticated: true, auth_required: false }),
    );
    const api = createHttpApi("http://api.test", fetchMock as typeof fetch, "sx_test_key");
    expect((await api.whoAmI()).role).toBe("admin");
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("http://api.test/api/v1/me");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("sx_test_key");
  });
});

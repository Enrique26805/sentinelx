/**
 * GET /api/investigations/:id/events — live progress for one investigation.
 *
 * This Route Handler lives in the dashboard, so the browser only ever talks
 * to the dashboard (same origin, no CORS). With a real backend it passes the
 * backend's Server-Sent Events stream straight through; in mock mode it
 * produces the same events from the mock store.
 */

import { apiKey, backendUrl, getApi } from "@/lib/api";
import { parseId } from "@/lib/api/filters";
import { toStream, watchInvestigation } from "@/lib/api/sse";

const SSE_HEADERS = {
  "Content-Type": "text/event-stream; charset=utf-8",
  "Cache-Control": "no-cache, no-transform",
  Connection: "keep-alive",
  "X-Accel-Buffering": "no",
};

export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const id = parseId((await context.params).id);
  if (id === null) return new Response("Not found", { status: 404 });

  const base = backendUrl();
  if (base) {
    // Proxy: stop reading from the backend as soon as the browser goes away.
    const upstream = await fetch(`${base}/api/v1/investigations/${id}/events`, {
      // Our server adds the key as a header. A browser's EventSource cannot set
      // headers, which is why proxying is safer than putting the key in the URL.
      headers: { Accept: "text/event-stream", ...(apiKey() ? { "X-API-Key": apiKey()! } : {}) },
      cache: "no-store",
      signal: request.signal,
    }).catch(() => null);
    if (!upstream) return new Response("Backend unreachable", { status: 502 });
    if (!upstream.ok || !upstream.body) {
      return new Response(upstream.statusText || "Error", { status: upstream.status });
    }
    return new Response(upstream.body, { headers: SSE_HEADERS });
  }

  const api = await getApi();
  if (!(await api.getInvestigation(id))) return new Response("Not found", { status: 404 });
  const messages = watchInvestigation(() => api.getInvestigation(id), { signal: request.signal });
  return new Response(toStream(messages), { headers: SSE_HEADERS });
}

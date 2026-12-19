import "server-only";
import { connection } from "next/server";
import type { SentinelApi } from "./client";
import { createHttpApi } from "./http";
import { mockApi } from "./mock/mockApi";

let httpApi: SentinelApi | null = null;

/**
 * Return the API the dashboard should use.
 *
 * Set SENTINELX_API_URL (for example http://localhost:8000) to use the real
 * backend; leave it unset to use the built-in synthetic data. Set
 * SENTINELX_API_KEY too when the backend requires keys. The variable has
 * no NEXT_PUBLIC_ prefix, so it is read on the server and never shipped to the
 * browser.
 *
 * `await connection()` tells Next.js this data belongs to the request, not to
 * build time, so the queue is never frozen into static HTML.
 */
export async function getApi(): Promise<SentinelApi> {
  await connection();
  const url = process.env.SENTINELX_API_URL?.trim();
  if (!url) return mockApi;
  httpApi ??= createHttpApi(url, fetch, apiKey() ?? undefined);
  return httpApi;
}

/**
 * The API key the dashboard sends to the backend (SENTINELX_API_KEY), if any.
 * It stays on the dashboard's server: the browser never sees it.
 */
export function apiKey(): string | null {
  return process.env.SENTINELX_API_KEY?.trim() || null;
}

/** The backend's base URL, or null in mock mode. Used by the live-progress proxy. */
export function backendUrl(): string | null {
  return process.env.SENTINELX_API_URL?.trim().replace(/\/+$/, "") || null;
}

export type { SentinelApi } from "./client";

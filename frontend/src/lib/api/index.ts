import { connection } from "next/server";
import type { SentinelApi } from "./client";
import { mockApi } from "./mock/mockApi";

/**
 * Return the API the dashboard should use.
 *
 * `await connection()` tells Next.js this data belongs to the request, not to
 * build time. Alert queues change every minute, so the page must never be
 * frozen into static HTML when the real backend is plugged in.
 */
export async function getApi(): Promise<SentinelApi> {
  await connection();
  return mockApi;
}

export type { SentinelApi } from "./client";

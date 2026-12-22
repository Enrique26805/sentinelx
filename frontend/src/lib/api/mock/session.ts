/**
 * Demo state that lives with the visitor instead of on the server.
 *
 * On a serverless host such as Vercel, two requests can be answered by two
 * different server processes, and pages and Route Handlers may be separate
 * functions altogether. Anything kept in server memory by one request may be
 * missing in the next. So in demo mode the server remembers nothing: each
 * change (a decision, a note, a started investigation) is appended to a small
 * log in the visitor's cookie, and every request rebuilds its MockStore by
 * starting from the fixtures and applying that log again. The same log always
 * gives the same store, whichever process does the work.
 *
 * It also keeps visitors apart: nobody sees notes typed by somebody else.
 */

import { deflateRawSync, inflateRawSync } from "node:zlib";
import type { SentinelApi } from "../client";
import type { AlertStatus, ApprovalDecision, IncidentUpdate, InvestigationCreate } from "../types";
import { createMockApi, MOCK_ACTOR } from "./mockApi";
import { MockStore } from "./store";

export const DEMO_COOKIE = "sentinelx_demo";

/** Browsers drop cookies above 4096 bytes (name and attributes included). */
export const MAX_COOKIE_VALUE = 3500;
/** The cookie comes from the browser, so limit what it can expand to. */
const MAX_LOG_BYTES = 64 * 1024;

/** One recorded change and when it happened (`at`, in milliseconds). */
export type DemoChange = { at: number } & (
  | { kind: "alert"; id: number; status: AlertStatus }
  | { kind: "incident"; id: number; update: IncidentUpdate }
  | { kind: "note"; id: number; message: string }
  | { kind: "investigation"; id: number; body: InvestigationCreate }
  | { kind: "approval"; id: string; decision: ApprovalDecision }
);

/** Read the log from the cookie. A missing or damaged cookie is an empty log. */
export function decodeLog(value: string | undefined): DemoChange[] {
  if (!value) return [];
  try {
    const json = inflateRawSync(Buffer.from(value, "base64url"), { maxOutputLength: MAX_LOG_BYTES }).toString("utf8");
    const log: unknown = JSON.parse(json);
    return Array.isArray(log) ? (log as DemoChange[]) : [];
  } catch {
    return [];
  }
}

/**
 * Pack the log into a cookie value. When it no longer fits, the oldest
 * changes are forgotten first; the newest one must fit or this throws.
 */
export function encodeLog(log: DemoChange[]): string {
  for (let start = 0; start < log.length; start++) {
    const json = JSON.stringify(log.slice(start));
    if (Buffer.byteLength(json) > MAX_LOG_BYTES) continue;
    const value = deflateRawSync(json).toString("base64url");
    if (value.length <= MAX_COOKIE_VALUE) return value;
  }
  throw new Error("This is too long for the demo to remember. Try a shorter text.");
}

function apply(store: MockStore, change: DemoChange) {
  switch (change.kind) {
    case "alert":
      return store.setAlertStatus(change.id, change.status);
    case "incident":
      return store.updateIncident(change.id, change.update);
    case "note":
      return store.addNote(change.id, change.message);
    case "investigation":
      return store.startInvestigation(change.body, change.id);
    case "approval":
      return store.decide(change.id, change.decision, MOCK_ACTOR);
  }
}

/**
 * A mock API holding the fixtures plus the changes in `cookie`. Each new
 * change calls `save` with the cookie value to send back to the browser.
 */
export function createSessionApi(
  cookie: string | undefined,
  save: (value: string) => void,
  clock: () => number = Date.now,
): SentinelApi {
  let replayingAt: number | null = null;
  const nowMs = () => replayingAt ?? clock();
  const store = new MockStore(() => new Date(nowMs()).toISOString(), nowMs);

  let log: DemoChange[] = [];
  for (const change of decodeLog(cookie)) {
    try {
      replayingAt = change.at;
      apply(store, change);
      log.push(change);
    } catch {
      // Not a change this version understands (an old or edited cookie): skip it.
    }
  }
  replayingAt = null;

  /** Apply a new change, then remember it. */
  function record<T>(change: DemoChange, run: () => T): T {
    const next = [...log, change];
    const value = encodeLog(next); // before applying, so a refused change changes nothing
    replayingAt = change.at;
    try {
      const result = run();
      log = next;
      save(value);
      return result;
    } finally {
      replayingAt = null;
    }
  }

  return {
    ...createMockApi(store),
    async updateAlertStatus(id, status) {
      return record({ at: clock(), kind: "alert", id, status }, () => store.setAlertStatus(id, status));
    },
    async updateIncident(id, update) {
      return record({ at: clock(), kind: "incident", id, update }, () => store.updateIncident(id, update));
    },
    async addNote(id, message) {
      return record({ at: clock(), kind: "note", id, message }, () => store.addNote(id, message));
    },
    async startInvestigation(body) {
      const id = store.newInvestigationId();
      return record({ at: clock(), kind: "investigation", id, body }, () => store.startInvestigation(body, id));
    },
    async decideApproval(id, decision) {
      return record({ at: clock(), kind: "approval", id, decision }, () => store.decide(id, decision, MOCK_ACTOR));
    },
  };
}

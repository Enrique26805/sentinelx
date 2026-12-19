/**
 * Server-Sent Events (SSE) for investigation progress.
 *
 * SSE is a one-way stream over ordinary HTTP: the server keeps the response
 * open and writes small text messages, each like
 *
 *   event: step
 *   data: {"seq": 3, "message": "Called get_events_by_ip", ...}
 *
 * followed by a blank line. The browser's built-in EventSource reads them.
 * The backend streams these itself; in mock mode this generator produces the
 * same events by watching the mock store, so the page can't tell the
 * difference.
 */

import { toSummary } from "./mock/investigations";
import { isFinished, type Investigation } from "./types";

export function sseMessage(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

export interface WatchOptions {
  intervalMs?: number;
  signal?: AbortSignal;
  /** Give up after this long, so an abandoned stream can't run forever. */
  timeoutMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Poll `load` and yield an SSE message for every new step, every new evidence
 * item and every status change, then `end` when the investigation finishes.
 * This mirrors the backend's stream_events loop.
 */
export async function* watchInvestigation(
  load: () => Promise<Investigation | null>,
  { intervalMs = 400, signal, timeoutMs = 10 * 60_000, sleep = defaultSleep }: WatchOptions = {},
): AsyncGenerator<string> {
  let lastStep = 0;
  let lastEvidence = 0;
  let lastStatus: string | null = null;
  const deadline = Date.now() + timeoutMs;

  while (!signal?.aborted && Date.now() < deadline) {
    const investigation = await load();
    if (!investigation) return;
    for (const step of investigation.steps) {
      if (step.seq > lastStep) {
        yield sseMessage("step", step);
        lastStep = step.seq;
      }
    }
    for (const item of investigation.evidence) {
      if (item.id > lastEvidence) {
        yield sseMessage("evidence", item);
        lastEvidence = item.id;
      }
    }
    if (investigation.status !== lastStatus) {
      yield sseMessage("status", { status: investigation.status });
      lastStatus = investigation.status;
    }
    if (isFinished(investigation.status)) {
      yield sseMessage("end", toSummary(investigation));
      return;
    }
    await sleep(intervalMs);
  }
}

/** Turn an async generator of strings into a streaming HTTP body. */
export function toStream(messages: AsyncGenerator<string>): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    async pull(controller) {
      const { value, done } = await messages.next();
      if (done) controller.close();
      else controller.enqueue(encoder.encode(value));
    },
    async cancel() {
      await messages.return(undefined);
    },
  });
}

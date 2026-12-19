/**
 * Mock investigations.
 *
 * The fixture is the real output of SentinelX's backend: four investigations
 * run against the synthetic lab (two malicious cases, the approved port scan,
 * and an agent run that failed because no local model was running), with
 * timestamps moved into the lab week and long id lists shortened.
 *
 * New investigations started in mock mode replay a fixture step by step, so
 * the live progress view can be tried without the backend.
 */

import type { Investigation, InvestigationCreate, InvestigationSummary } from "../types";
import fixture from "./fixtures/investigations.json";

export const MOCK_INVESTIGATIONS = fixture as unknown as Investigation[];

/** How long the replay waits between steps, in milliseconds. */
export const REPLAY_STEP_MS = 350;

export function toSummary(i: Investigation): InvestigationSummary {
  return {
    id: i.id,
    incident_id: i.incident_id,
    mode: i.mode,
    status: i.status,
    request: i.request,
    target_ip: i.target_ip,
    target_user: i.target_user,
    created_at: i.created_at,
    started_at: i.started_at,
    finished_at: i.finished_at,
    error: i.error,
    verdict: i.verdict,
    severity: i.severity,
    score: i.score,
    case_ref: i.case_ref,
    open_case: i.open_case,
    planner: i.planner ?? null,
  };
}

/** A queued replay: the finished investigation we will reveal, and when it started. */
export interface Replay {
  template: Investigation;
  startedAt: number;
}

/**
 * Pick the fixture to replay for a new request. The engine is deterministic,
 * so the same target gives the same result; for an unknown target we replay
 * the first case, clearly labelled as demo data by the sidebar.
 */
export function pickTemplate(body: InvestigationCreate): Investigation {
  const completed = MOCK_INVESTIGATIONS.filter((i) => i.status === "completed");
  if (body.mode === "agent") return MOCK_INVESTIGATIONS.find((i) => i.mode === "agent")!;
  return (
    completed.find((i) => body.target_ip && i.target_ip === body.target_ip) ??
    completed.find((i) => body.target_user && i.target_user === body.target_user) ??
    completed[0]
  );
}

/**
 * What a replay looks like `elapsedMs` after it started: queued for one step,
 * then running with one more step revealed every REPLAY_STEP_MS, then finished
 * with its evidence and report.
 */
export function replayAt(
  replay: Replay,
  id: number,
  body: InvestigationCreate,
  elapsedMs: number,
): Investigation {
  const t = replay.template;
  const created = new Date(replay.startedAt).toISOString();
  const base: Investigation = {
    ...structuredClone(t),
    id,
    incident_id: body.incident_id ?? null,
    request: body.request || t.request,
    created_at: created,
    started_at: null,
    finished_at: null,
    status: "queued",
    steps: [],
    evidence: [],
    report: null,
    verdict: null,
    severity: null,
    score: null,
    error: null,
    open_case: body.open_case,
    planner: body.mode === "agent" ? (body.planner ?? "heuristic") : null,
    case_ref: null,
  };
  const revealed = Math.floor(elapsedMs / REPLAY_STEP_MS) - 1;
  if (revealed < 0) return base;

  const stepTime = (i: number) => new Date(replay.startedAt + (i + 1) * REPLAY_STEP_MS).toISOString();
  const steps = t.steps.slice(0, revealed).map((s, i) => ({ ...s, id: id * 1000 + i, created_at: stepTime(i) }));
  // Evidence appears as the tool calls that produced it are revealed.
  const toolCalls = steps.filter((s) => s.kind === "tool_call").length;
  const evidence = t.evidence
    .slice(0, toolCalls)
    .map((e, i) => ({ ...e, id: id * 1000 + i, investigation_id: id }));
  const running: Investigation = { ...base, status: "running", started_at: stepTime(0), steps, evidence };
  if (revealed < t.steps.length) return running;

  return {
    ...running,
    status: t.status,
    finished_at: stepTime(t.steps.length),
    report: structuredClone(t.report),
    verdict: t.verdict,
    severity: t.severity,
    score: t.score,
    error: t.error,
    evidence: t.evidence.map((e, i) => ({ ...e, id: id * 1000 + i, investigation_id: id })),
  };
}

"use server";

/**
 * Server Actions: functions that run on the dashboard's server but can be
 * called from a form or button in the browser. Next.js turns the call into a
 * POST request behind the scenes.
 *
 * Anyone can send that request, so every action checks its inputs as if they
 * came from a stranger, exactly like an API endpoint would.
 */

import { isIP } from "node:net";
import { refresh, revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { getApi } from "@/lib/api";
import { ALERT_STATUSES, INCIDENT_STATUSES, SEVERITIES } from "@/lib/api/types";

function requireId(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
    throw new Error("Invalid id.");
  }
  return value;
}

function requireOneOf<T extends string>(value: unknown, allowed: readonly T[], field: string): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    throw new Error(`Invalid ${field}.`);
  }
  return value as T;
}

/** Re-render the screens that show alerts and incidents with fresh data. */
function refreshScreens() {
  revalidatePath("/alerts");
  revalidatePath("/incidents", "layout");
  refresh();
}

export async function setAlertStatus(id: number, status: string) {
  const api = await getApi();
  await api.updateAlertStatus(requireId(id), requireOneOf(status, ALERT_STATUSES, "status"));
  refreshScreens();
}

export async function setIncidentStatus(id: number, status: string) {
  const api = await getApi();
  await api.updateIncident(requireId(id), {
    status: requireOneOf(status, INCIDENT_STATUSES, "status"),
  });
  refreshScreens();
}

export async function setIncidentSeverity(id: number, severity: string) {
  const api = await getApi();
  await api.updateIncident(requireId(id), {
    severity: requireOneOf(severity, SEVERITIES, "severity"),
  });
  refreshScreens();
}

export type NoteFormState = { error: string | null; ok: boolean };

export async function addIncidentNote(
  id: number,
  _previous: NoteFormState,
  formData: FormData,
): Promise<NoteFormState> {
  const message = String(formData.get("message") ?? "").trim();
  if (!message) return { error: "Write a note first.", ok: false };
  if (message.length > 4000) return { error: "Notes can be at most 4000 characters.", ok: false };
  try {
    const api = await getApi();
    await api.addNote(requireId(id), message);
  } catch {
    return { error: "The note could not be saved. Try again.", ok: false };
  }
  refreshScreens();
  return { error: null, ok: true };
}

export type StartInvestigationState = { error: string | null };

/**
 * Start an investigation from the form on /investigations/new, then open its
 * page. Every field is checked here, the same way the backend checks it,
 * so the analyst gets a clear message instead of a failed request.
 */
export async function startInvestigation(
  _previous: StartInvestigationState,
  formData: FormData,
): Promise<StartInvestigationState> {
  const request = String(formData.get("request") ?? "").trim();
  const targetIp = String(formData.get("target_ip") ?? "").trim();
  const targetUser = String(formData.get("target_user") ?? "").trim();
  const incidentRaw = String(formData.get("incident_id") ?? "").trim();
  const mode = formData.get("mode") === "agent" ? "agent" : "engine";
  const planner = mode === "agent" ? (formData.get("planner") === "ollama" ? "ollama" : "heuristic") : null;

  if (!request && !targetIp && !targetUser) {
    return { error: "Give a target IP, a username, or describe what to investigate." };
  }
  if (request.length > 2000) return { error: "The request can be at most 2000 characters." };
  if (targetIp && !isIP(targetIp)) return { error: `"${targetIp}" is not a valid IP address.` };
  if (targetUser && !/^[A-Za-z0-9._@$-]{1,100}$/.test(targetUser)) {
    return { error: "Usernames can contain letters, digits and . _ @ $ - (up to 100)." };
  }
  if (incidentRaw && !/^\d{1,9}$/.test(incidentRaw)) return { error: "The incident number is not valid." };

  let id: number;
  try {
    const api = await getApi();
    const investigation = await api.startInvestigation({
      mode,
      request,
      target_ip: targetIp || null,
      target_user: targetUser || null,
      incident_id: incidentRaw ? Number(incidentRaw) : null,
      open_case: formData.get("open_case") === "on",
      planner,
    });
    id = investigation.id;
  } catch (error) {
    return { error: `The investigation could not be started: ${(error as Error).message}` };
  }
  revalidatePath("/investigations");
  redirect(`/investigations/${id}`); // throws, so it must sit outside the try block
}

export type DecisionState = { error: string | null; done: boolean };

/**
 * Approve or reject a proposed response action. Only an admin identity may
 * decide, and SentinelX still executes nothing: the decision is a record for
 * a human responder, written to the case file and the audit log.
 */
export async function decideApproval(
  id: string,
  _previous: DecisionState,
  formData: FormData,
): Promise<DecisionState> {
  if (typeof id !== "string" || !/^APR-\d{1,9}$/.test(id)) return { error: "Unknown approval.", done: false };
  const decision = formData.get("decision");
  if (decision !== "approved" && decision !== "rejected") return { error: "Choose approve or reject.", done: false };
  const note = String(formData.get("note") ?? "").trim();
  if (note.length > 2000) return { error: "The note can be at most 2000 characters.", done: false };
  if (decision === "rejected" && !note) return { error: "Say why you are rejecting it, for the record.", done: false };

  try {
    const api = await getApi();
    await api.decideApproval(id, { decision, note });
  } catch (error) {
    const status = (error as { status?: number }).status;
    const message =
      status === 401 || status === 403
        ? "Only an admin can decide approvals. The dashboard's API key does not have the admin role."
        : status === 409 || error instanceof Error && /already/.test(error.message)
          ? "Someone already decided this approval. Reload to see the decision."
          : "The decision could not be saved. Try again.";
    return { error: message, done: false };
  }
  revalidatePath("/approvals");
  refreshScreens();
  return { error: null, done: true };
}

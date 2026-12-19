"use server";

/**
 * Server Actions: functions that run on the dashboard's server but can be
 * called from a form or button in the browser. Next.js turns the call into a
 * POST request behind the scenes.
 *
 * Anyone can send that request, so every action checks its inputs as if they
 * came from a stranger, exactly like an API endpoint would.
 */

import { refresh, revalidatePath } from "next/cache";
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

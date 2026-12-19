import { setIncidentSeverity, setIncidentStatus } from "@/app/actions";
import { SubmitButton } from "@/components/ui/SubmitButton";
import { INCIDENT_STATUSES, SEVERITIES, type Incident } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

const selectClass =
  "h-8 rounded-md border border-line bg-surface-2 px-2 text-xs text-ink focus:border-accent/60 focus:outline-none";

/**
 * Change an incident's status or severity. These are plain HTML forms posting
 * to Server Actions, so they work even before the page's JavaScript loads.
 * The backend records every change as a note in the timeline.
 */
export function IncidentControls({ incident }: { incident: Incident }) {
  return (
    <div className="flex flex-wrap items-center gap-4">
      <form
        action={async (formData: FormData) => {
          "use server";
          await setIncidentStatus(incident.id, String(formData.get("status")));
        }}
        className="flex items-center gap-2"
      >
        <label htmlFor="status" className="text-xs text-ink-3">
          Status
        </label>
        <select id="status" name="status" defaultValue={incident.status} className={selectClass}>
          {INCIDENT_STATUSES.map((s) => (
            <option key={s} value={s}>
              {labelFor(s)}
            </option>
          ))}
        </select>
        <SubmitButton>Update</SubmitButton>
      </form>
      <form
        action={async (formData: FormData) => {
          "use server";
          await setIncidentSeverity(incident.id, String(formData.get("severity")));
        }}
        className="flex items-center gap-2"
      >
        <label htmlFor="severity" className="text-xs text-ink-3">
          Severity
        </label>
        <select id="severity" name="severity" defaultValue={incident.severity} className={selectClass}>
          {SEVERITIES.map((s) => (
            <option key={s} value={s} className="capitalize">
              {s}
            </option>
          ))}
        </select>
        <SubmitButton>Update</SubmitButton>
      </form>
    </div>
  );
}

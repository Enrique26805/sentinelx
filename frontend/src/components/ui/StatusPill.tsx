import clsx from "clsx";
import { labelFor } from "@/lib/format";

/** Colours for alert, incident and investigation statuses. */
const STYLES: Record<string, string> = {
  new: "text-accent bg-accent/10",
  triaged: "text-violet-300 bg-violet-400/10",
  open: "text-sev-high bg-sev-high/10",
  investigating: "text-violet-300 bg-violet-400/10",
  contained: "text-emerald-300 bg-emerald-400/10",
  resolved: "text-emerald-300 bg-emerald-400/10",
  closed: "text-ink-3 bg-surface-3",
  queued: "text-ink-2 bg-surface-3",
  running: "text-accent bg-accent/10",
  completed: "text-emerald-300 bg-emerald-400/10",
  failed: "text-sev-critical bg-sev-critical/10",
  pending: "text-sev-high bg-sev-high/10",
  approved: "text-emerald-300 bg-emerald-400/10",
  rejected: "text-ink-2 bg-surface-3",
};

export function StatusPill({ status }: { status: string }) {
  return (
    <span
      className={clsx(
        "inline-flex rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        STYLES[status] ?? "bg-surface-3 text-ink-2",
      )}
    >
      {labelFor(status)}
    </span>
  );
}

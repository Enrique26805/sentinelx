import clsx from "clsx";
import { labelFor } from "@/lib/format";

const STYLES: Record<string, string> = {
  new: "text-accent bg-accent/10",
  triaging: "text-violet-300 bg-violet-400/10",
  escalated: "text-sev-high bg-sev-high/10",
  closed: "text-ink-3 bg-surface-3",
};

export function StatusPill({ status }: { status: string }) {
  return (
    <span
      className={clsx(
        "inline-flex rounded-full px-2 py-0.5 text-xs font-medium",
        STYLES[status] ?? "bg-surface-3 text-ink-2",
      )}
    >
      {labelFor(status)}
    </span>
  );
}

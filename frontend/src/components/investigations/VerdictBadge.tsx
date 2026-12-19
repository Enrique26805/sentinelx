import clsx from "clsx";
import type { Verdict } from "@/lib/api/types";

const STYLES: Record<Verdict, string> = {
  malicious: "bg-sev-critical/15 text-sev-critical ring-sev-critical/40",
  suspicious: "bg-sev-medium/15 text-sev-medium ring-sev-medium/40",
  inconclusive: "bg-surface-3 text-ink-2 ring-line-strong",
  benign: "bg-emerald-400/10 text-emerald-300 ring-emerald-400/30",
};

/** The engine's overall judgement. Distinct from severity: how sure vs how bad. */
export function VerdictBadge({ verdict, className }: { verdict: Verdict; className?: string }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded px-2 py-0.5 text-[11px] font-semibold tracking-wide uppercase ring-1 ring-inset",
        STYLES[verdict],
        className,
      )}
    >
      {verdict}
    </span>
  );
}

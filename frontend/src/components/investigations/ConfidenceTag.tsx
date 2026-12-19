import clsx from "clsx";
import type { Confidence } from "@/lib/api/types";

/**
 * How a piece of evidence is known. Keeping these apart is how SentinelX
 * separates facts from guesses:
 * - observed: seen directly in log or endpoint data
 * - derived: worked out from observed data (a count, a pattern)
 * - external: what an outside source says (threat intelligence)
 * - hypothesis: a possible explanation that still needs checking
 */
export const CONFIDENCE_HELP: Record<Confidence, string> = {
  observed: "Seen directly in the data",
  derived: "Worked out from observed data",
  external: "Reported by an outside source",
  hypothesis: "A possible explanation, not yet proven",
};

const STYLES: Record<Confidence, string> = {
  observed: "border-emerald-400/40 text-emerald-300",
  derived: "border-accent/40 text-accent",
  external: "border-violet-400/40 text-violet-300",
  hypothesis: "border-sev-medium/40 text-sev-medium",
};

export function ConfidenceTag({ confidence }: { confidence: Confidence }) {
  return (
    <span
      title={CONFIDENCE_HELP[confidence]}
      className={clsx("inline-flex rounded border px-1.5 py-0.5 text-[10px] font-medium tracking-wide uppercase", STYLES[confidence])}
    >
      {confidence}
    </span>
  );
}

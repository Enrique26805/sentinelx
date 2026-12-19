import { formatPercent } from "@/lib/format";

/** A small bar showing how confident a detector or the agent is (0 to 1). */
export function ConfidenceBar({ value }: { value: number }) {
  const pct = Math.round(Math.min(1, Math.max(0, value)) * 100);
  return (
    <div className="flex items-center gap-2" title={`Confidence ${formatPercent(value)}`}>
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-surface-3">
        <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
      </div>
      <span className="w-8 text-right font-mono text-[11px] tabular-nums text-ink-3">{pct}%</span>
    </div>
  );
}

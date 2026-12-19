import type { Technique } from "@/lib/api/types";
import { tacticFor } from "@/lib/mitre";

export function MitreTag({ technique }: { technique: Technique }) {
  const tactic = tacticFor(technique.id);
  return (
    <span
      title={tactic ? `${technique.name} (${tactic})` : technique.name}
      className="inline-flex items-center rounded border border-line-strong bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-2"
    >
      {technique.id}
    </span>
  );
}

import type { MitreTechnique } from "@/lib/api/types";

export function MitreTag({ technique }: { technique: MitreTechnique }) {
  return (
    <span
      title={`${technique.name} (${technique.tactic})`}
      className="inline-flex items-center rounded border border-line-strong bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-2"
    >
      {technique.id}
    </span>
  );
}

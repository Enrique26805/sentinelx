import { Bot, CheckCircle2, CircleAlert } from "lucide-react";
import { Card } from "@/components/ui/Card";
import type { AgentDetails } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

/** Show "[E001]" evidence references in the narrative as small tags. */
function Narrative({ text }: { text: string }) {
  const parts = text.split(/(\[E\d+\])/g);
  return (
    <p className="text-sm leading-relaxed text-ink">
      {parts.map((part, i) =>
        /^\[E\d+\]$/.test(part) ? (
          <span key={i} className="mx-0.5 rounded bg-surface-3 px-1 font-mono text-[10px] text-ink-2">
            {part.slice(1, -1)}
          </span>
        ) : (
          <span key={i}>{part}</span>
        ),
      )}
    </p>
  );
}

interface Grounding {
  sentences?: number;
  supported?: number;
  unsupported?: string[];
}

/**
 * What the AI agent did and said. The narrative is checked sentence by
 * sentence against the evidence ("grounding"); text that fails the check is
 * replaced by a deterministic summary, and the panel says which one you see.
 */
export function AgentPanel({ agent }: { agent: AgentDetails }) {
  const grounding = ((agent.grounding as { final?: Grounding }).final ?? {}) as Grounding;
  const trace = agent.trace as {
    step?: number;
    tool?: string;
    rationale?: string;
    outcome?: string;
    evidence_id?: string;
    success?: boolean;
  }[];
  const decisions = Object.entries(agent.decisions ?? {});
  return (
    <Card
      title={
        <span className="inline-flex items-center gap-2">
          <Bot className="size-4 text-accent" aria-hidden /> AI agent
        </span>
      }
      actions={
        <span className="text-xs text-ink-3">
          Planner: {agent.planner}
          {agent.finish_reason ? ` · ${labelFor(agent.finish_reason)}` : ""}
        </span>
      }
    >
      <div className="space-y-4">
        <div className="space-y-2">
          <Narrative text={agent.narrative} />
          <p className="flex items-center gap-1.5 text-xs text-ink-3">
            {grounding.unsupported?.length ? (
              <CircleAlert className="size-3.5 text-sev-medium" aria-hidden />
            ) : (
              <CheckCircle2 className="size-3.5 text-emerald-400" aria-hidden />
            )}
            {grounding.sentences != null
              ? `${grounding.supported ?? 0} of ${grounding.sentences} sentences backed by evidence`
              : "Grounding not reported"}
            {" · "}
            {agent.narrative_source === "llm" ? "written by the language model" : "deterministic summary"}
          </p>
          {grounding.unsupported?.length ? (
            <ul className="list-disc pl-5 text-xs text-sev-medium">
              {grounding.unsupported.map((s, i) => (
                <li key={i}>Unsupported: {s}</li>
              ))}
            </ul>
          ) : null}
        </div>

        {decisions.length ? (
          <div>
            <h3 className="text-[11px] font-semibold tracking-wide text-ink-3 uppercase">Proposed actions and their state</h3>
            <ul className="mt-1 flex flex-wrap gap-1.5">
              {decisions.map(([key, state]) => (
                <li key={key} className="rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                  {key.length > 48 ? `${key.slice(0, 45)}…` : key}: <span className="text-sev-high">{state}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {trace.length ? (
          <details>
            <summary className="cursor-pointer text-xs text-ink-3 hover:text-ink-2">
              Planning trace: why each tool was chosen ({trace.length} steps)
            </summary>
            <ol className="mt-2 space-y-1.5">
              {trace.map((t, i) => (
                <li key={i} className="grid grid-cols-[2rem_1fr] gap-2 text-xs">
                  <span className="text-right font-mono text-ink-3">{t.step ?? i + 1}</span>
                  <span>
                    <span className="font-mono text-ink">{t.tool ?? "finish"}</span>
                    {t.outcome ? <span className="text-ink-3"> · {t.outcome}</span> : null}
                    {t.evidence_id ? <span className="text-ink-3"> · {t.evidence_id}</span> : null}
                    {t.rationale ? <span className="block text-ink-2">{t.rationale}</span> : null}
                  </span>
                </li>
              ))}
            </ol>
          </details>
        ) : null}
      </div>
    </Card>
  );
}

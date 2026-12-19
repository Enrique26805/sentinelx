import { BookOpen } from "lucide-react";
import { MitreTag } from "@/components/ui/MitreTag";
import type { KnowledgePassage, RelatedKnowledge } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

/**
 * Passages retrieved from the knowledge base (ATT&CK, playbooks, advisories).
 * Each one carries its citation. They are reference material: they explain
 * what a behaviour usually means, never prove that it happened here.
 */
export function KnowledgeResults({
  passages,
  notice,
}: {
  passages: (KnowledgePassage | RelatedKnowledge)[];
  notice?: string;
}) {
  return (
    <div className="space-y-3">
      {notice ? (
        <p className="flex items-start gap-2 rounded-md border border-violet-400/30 bg-violet-400/5 px-3 py-2 text-xs text-violet-200">
          <BookOpen className="mt-0.5 size-3.5 shrink-0" aria-hidden />
          {notice}
        </p>
      ) : null}
      <ol className="space-y-3">
        {passages.map((p) => {
          const { citation } = p;
          const [heading, ...body] = p.text.split("\n");
          return (
            <li key={`${citation.chunk_id}-${"for_technique" in p ? p.for_technique : p.rank}`} className="rounded-md border border-line p-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded bg-violet-400/10 px-1.5 py-0.5 text-[10px] tracking-wide text-violet-300 uppercase">
                  {labelFor(citation.source_type)}
                </span>
                <span className="font-medium text-ink">{citation.title}</span>
                {citation.section ? <span className="text-ink-3">· {citation.section}</span> : null}
                {"for_technique" in p ? (
                  <span className="ml-auto text-ink-3">explains {p.for_technique}</span>
                ) : (
                  <span className="ml-auto font-mono text-ink-3 tabular-nums">score {p.score.toFixed(2)}</span>
                )}
              </div>
              <p className="mt-1.5 text-sm leading-relaxed whitespace-pre-line text-ink-2">
                {body.length ? body.join("\n") : heading}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {(p.techniques ?? []).map((t) => (
                  <MitreTag key={t} technique={{ id: t, name: t }} />
                ))}
                <span className="font-mono text-[11px] text-ink-3">{citation.path ?? citation.doc_id}</span>
              </div>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

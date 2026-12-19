import { CONFIDENCE_LEVELS, type Evidence } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { CONFIDENCE_HELP, ConfidenceTag } from "./ConfidenceTag";

/**
 * Everything the investigation collected, grouped by how it is known. Each
 * item says which MCP server and tool produced it, when, and its limits, and
 * keeps the untouched source data one click away (evidence provenance).
 */
export function EvidenceList({ evidence, live }: { evidence: Evidence[]; live?: boolean }) {
  if (!evidence.length) {
    return <p className="text-sm text-ink-3">{live ? "No evidence collected yet." : "No evidence was collected."}</p>;
  }
  return (
    <div className="space-y-5">
      {CONFIDENCE_LEVELS.map((level) => {
        const items = evidence.filter((e) => e.confidence === level);
        if (!items.length) return null;
        return (
          <section key={level} aria-label={`${level} evidence`}>
            <div className="mb-2 flex items-center gap-2">
              <ConfidenceTag confidence={level} />
              <span className="text-xs text-ink-3">
                {CONFIDENCE_HELP[level]} · {items.length}
              </span>
            </div>
            <ul className="divide-y divide-line rounded-md border border-line">
              {items.map((e) => (
                <li key={e.id} className="space-y-1 px-3 py-2.5">
                  <div className="text-sm text-ink">{e.summary}</div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-3">
                    <span className="font-mono">
                      {e.source_server}.{e.tool}
                    </span>
                    {e.entity ? <span className="font-mono text-ink-2">{e.entity}</span> : null}
                    {e.observed_at ? <span>Observed {formatDateTime(e.observed_at)}</span> : null}
                    <span>Collected {formatDateTime(e.collected_at)}</span>
                  </div>
                  {e.limitations ? <p className="text-xs text-sev-medium/90">Limitation: {e.limitations}</p> : null}
                  <details className="text-xs">
                    <summary className="cursor-pointer text-ink-3 hover:text-ink-2">
                      Source data{e.references.length ? ` · ${e.references.length} record ids` : ""}
                    </summary>
                    {e.references.length ? (
                      <p className="mt-1 font-mono break-all text-ink-3">{e.references.join(", ")}</p>
                    ) : null}
                    <pre className="mt-1 max-h-64 overflow-auto rounded bg-canvas p-2 font-mono text-[11px] text-ink-2">
                      {JSON.stringify(e.raw ?? e.data, null, 2)}
                    </pre>
                  </details>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

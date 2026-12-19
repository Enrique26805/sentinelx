import Link from "next/link";
import { EmptyState } from "@/components/ui/EmptyState";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusPill } from "@/components/ui/StatusPill";
import { incidentRef, investigationRef, type InvestigationSummary } from "@/lib/api/types";
import { formatDateTime, formatDuration, labelFor } from "@/lib/format";
import { VerdictBadge } from "./VerdictBadge";

export function InvestigationTable({ investigations }: { investigations: InvestigationSummary[] }) {
  if (!investigations.length) {
    return <EmptyState title="No investigations yet">Start one to see the engine or the agent at work.</EmptyState>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[900px] text-left text-sm">
        <thead className="border-b border-line text-[11px] tracking-wide text-ink-3 uppercase">
          <tr>
            <th scope="col" className="px-4 py-2.5 font-medium">Investigation</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Targets</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Verdict</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Incident</th>
            <th scope="col" className="px-4 py-2.5 text-right font-medium">Started</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {investigations.map((i) => (
            <tr key={i.id} className="align-top transition-colors hover:bg-surface-2">
              <td className="max-w-md px-4 py-3">
                <Link href={`/investigations/${i.id}`} className="font-medium text-ink hover:text-accent">
                  {i.request || "Investigation"}
                </Link>
                <div className="mt-0.5 text-xs text-ink-3">
                  <span className="font-mono">{investigationRef(i.id)}</span> · {labelFor(i.mode)}
                </div>
              </td>
              <td className="px-4 py-3">
                <div className="flex flex-wrap gap-1">
                  {[i.target_ip, i.target_user].filter(Boolean).map((t) => (
                    <span key={t} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                      {t}
                    </span>
                  ))}
                </div>
              </td>
              <td className="px-4 py-3">
                <StatusPill status={i.status} />
                {i.error ? <div className="mt-1 max-w-48 truncate text-xs text-sev-critical" title={i.error}>{i.error}</div> : null}
              </td>
              <td className="px-4 py-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  {i.verdict ? <VerdictBadge verdict={i.verdict} /> : <span className="text-xs text-ink-3">—</span>}
                  {i.severity ? <SeverityBadge severity={i.severity} /> : null}
                </div>
              </td>
              <td className="px-4 py-3 text-xs">
                {i.incident_id ? (
                  <Link href={`/incidents/${i.incident_id}`} className="font-mono text-accent hover:underline">
                    {incidentRef(i.incident_id)}
                  </Link>
                ) : (
                  <span className="text-ink-3">—</span>
                )}
              </td>
              <td className="px-4 py-3 text-right text-xs whitespace-nowrap text-ink-3">
                {formatDateTime(i.created_at)}
                {formatDuration(i.started_at, i.finished_at) ? (
                  <div>took {formatDuration(i.started_at, i.finished_at)}</div>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

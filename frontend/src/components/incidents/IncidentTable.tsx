import Link from "next/link";
import { EmptyState } from "@/components/ui/EmptyState";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusPill } from "@/components/ui/StatusPill";
import { incidentRef, type IncidentSummary } from "@/lib/api/types";
import { formatAge, formatDateTime } from "@/lib/format";

export function IncidentTable({ incidents, asOf }: { incidents: IncidentSummary[]; asOf: string }) {
  if (incidents.length === 0) {
    return <EmptyState title="No incidents match these filters" />;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[760px] text-left text-sm">
        <thead className="border-b border-line text-[11px] uppercase tracking-wide text-ink-3">
          <tr>
            <th scope="col" className="px-4 py-2.5 font-medium">Severity</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Incident</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
            <th scope="col" className="px-4 py-2.5 text-right font-medium">Alerts</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Opened</th>
            <th scope="col" className="px-4 py-2.5 text-right font-medium">Updated</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {incidents.map((incident) => (
            <tr key={incident.id} className="transition-colors hover:bg-surface-2">
              <td className="px-4 py-3">
                <SeverityBadge severity={incident.severity} />
              </td>
              <td className="px-4 py-3">
                <Link href={`/incidents/${incident.id}`} className="font-medium text-ink hover:text-accent">
                  {incident.title}
                </Link>
                <div className="mt-0.5 font-mono text-xs text-ink-3">{incidentRef(incident.id)}</div>
              </td>
              <td className="px-4 py-3">
                <StatusPill status={incident.status} />
              </td>
              <td className="px-4 py-3 text-right tabular-nums text-ink-2">{incident.alert_count}</td>
              <td className="px-4 py-3 text-xs whitespace-nowrap text-ink-2">{formatDateTime(incident.created_at)}</td>
              <td
                className="px-4 py-3 text-right text-xs whitespace-nowrap text-ink-3"
                title={formatDateTime(incident.updated_at)}
              >
                {formatAge(incident.updated_at, asOf)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

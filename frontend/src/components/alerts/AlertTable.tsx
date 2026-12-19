import clsx from "clsx";
import Link from "next/link";
import { EmptyState } from "@/components/ui/EmptyState";
import { MitreTag } from "@/components/ui/MitreTag";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusPill } from "@/components/ui/StatusPill";
import { alertHosts, alertIps } from "@/lib/api/alert-details";
import { alertQueryToSearch } from "@/lib/api/query-string";
import { alertRef, incidentRef, type Alert, type AlertQuery } from "@/lib/api/types";
import { formatAge, formatDateTime, labelFor } from "@/lib/format";

function EntityList({ alert }: { alert: Alert }) {
  const users = alert.users;
  const ips = alertIps(alert);
  const hosts = alertHosts(alert);
  const parts = [...users.slice(0, 2), ...ips.slice(0, 1), ...hosts.slice(0, 1)];
  const more = users.length + ips.length + hosts.length - parts.length;
  return (
    <div className="flex flex-wrap gap-1">
      {parts.map((p) => (
        <span key={p} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
          {p}
        </span>
      ))}
      {more > 0 ? <span className="px-1 text-[11px] text-ink-3">+{more}</span> : null}
    </div>
  );
}

export function AlertTable({
  alerts,
  asOf,
  query,
  selectedId,
}: {
  alerts: Alert[];
  asOf: string;
  query: AlertQuery;
  selectedId?: number;
}) {
  if (alerts.length === 0) {
    return (
      <EmptyState title="No alerts match these filters">
        Try removing a filter or searching for a different user, IP or host.
      </EmptyState>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[960px] text-left text-sm">
        <thead className="border-b border-line text-[11px] uppercase tracking-wide text-ink-3">
          <tr>
            <th scope="col" className="px-4 py-2.5 font-medium">Severity</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Alert</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Entities</th>
            <th scope="col" className="px-4 py-2.5 font-medium">ATT&amp;CK</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Source</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Incident</th>
            <th scope="col" className="px-4 py-2.5 text-right font-medium">Age</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {alerts.map((alert) => {
            const selected = alert.id === selectedId;
            const href = `/alerts${alertQueryToSearch(query, { alert: selected ? undefined : String(alert.id) })}`;
            return (
              <tr
                key={alert.id}
                className={clsx(
                  "align-top transition-colors",
                  selected ? "bg-accent/5" : "hover:bg-surface-2",
                )}
              >
                <td className="px-4 py-3">
                  <SeverityBadge severity={alert.severity} />
                </td>
                <td className="max-w-md px-4 py-3">
                  <Link
                    href={href}
                    scroll={false}
                    aria-current={selected ? "true" : undefined}
                    className={clsx(
                      "font-medium hover:text-accent",
                      alert.status === "closed" ? "text-ink-2" : "text-ink",
                    )}
                  >
                    {alert.summary}
                  </Link>
                  <div className="mt-0.5 flex items-center gap-2 text-xs text-ink-3">
                    <span className="font-mono">{alertRef(alert.id)}</span>
                    <span aria-hidden>·</span>
                    <span className="font-mono">{alert.rule}</span>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <EntityList alert={alert} />
                </td>
                <td className="px-4 py-3">
                  <div className="flex flex-wrap gap-1">
                    {alert.techniques.length ? (
                      alert.techniques.map((t) => <MitreTag key={t.id} technique={t} />)
                    ) : (
                      <span className="text-xs text-ink-3">—</span>
                    )}
                  </div>
                </td>
                <td className="px-4 py-3 text-xs whitespace-nowrap text-ink-2">{labelFor(alert.source)}</td>
                <td className="px-4 py-3">
                  <StatusPill status={alert.status} />
                </td>
                <td className="px-4 py-3 text-xs">
                  {alert.incident_id ? (
                    <Link
                      href={`/incidents/${alert.incident_id}`}
                      className="font-mono text-accent hover:underline"
                    >
                      {incidentRef(alert.incident_id)}
                    </Link>
                  ) : (
                    <span className="text-ink-3">—</span>
                  )}
                </td>
                <td
                  className="px-4 py-3 text-right text-xs whitespace-nowrap text-ink-3 tabular-nums"
                  title={formatDateTime(alert.first_seen)}
                >
                  {formatAge(alert.first_seen, asOf)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

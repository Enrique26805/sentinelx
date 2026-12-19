import { X } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { ConfidenceBar } from "@/components/ui/ConfidenceBar";
import { MitreTag } from "@/components/ui/MitreTag";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusPill } from "@/components/ui/StatusPill";
import { alertQueryToSearch } from "@/lib/api/query-string";
import type { Alert, AlertQuery } from "@/lib/api/types";
import { formatDateTime, labelFor } from "@/lib/format";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-ink-3">{label}</dt>
      <dd className="min-w-0 text-ink-2">{children}</dd>
    </div>
  );
}

function Mono({ items }: { items: string[] }) {
  if (!items.length) return <span className="text-ink-3">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {items.map((i) => (
        <span key={i} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px]">
          {i}
        </span>
      ))}
    </div>
  );
}

/** Details for the selected alert, shown beside the queue. */
export function AlertDetailPanel({ alert, query }: { alert: Alert; query: AlertQuery }) {
  return (
    <aside
      aria-label={`Alert ${alert.id}`}
      className="rounded-lg border border-line bg-surface xl:sticky xl:top-20"
    >
      <div className="flex items-start gap-3 border-b border-line p-4">
        <div className="min-w-0 space-y-2">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusPill status={alert.status} />
            <span className="font-mono text-xs text-ink-3">{alert.id}</span>
          </div>
          <h2 className="text-base leading-snug font-semibold">{alert.title}</h2>
        </div>
        <Link
          href={`/alerts${alertQueryToSearch(query)}`}
          scroll={false}
          className="ml-auto rounded p-1 text-ink-3 hover:bg-surface-2 hover:text-ink"
          aria-label="Close details"
        >
          <X className="size-4" />
        </Link>
      </div>
      <div className="space-y-4 p-4">
        <p className="text-sm leading-relaxed text-ink-2">{alert.description}</p>
        <dl className="divide-y divide-line/60">
          <Row label="Source">
            {labelFor(alert.source)} · <span className="font-mono text-xs">{alert.rule}</span>
          </Row>
          <Row label="Confidence">
            <ConfidenceBar value={alert.confidence} />
          </Row>
          <Row label="Events">{alert.eventCount}</Row>
          <Row label="First seen">{formatDateTime(alert.firstSeen)}</Row>
          <Row label="Last seen">{formatDateTime(alert.lastSeen)}</Row>
          <Row label="Users">
            <Mono items={alert.entities.users} />
          </Row>
          <Row label="IPs">
            <Mono items={alert.entities.ips} />
          </Row>
          <Row label="Hosts">
            <Mono items={alert.entities.hosts} />
          </Row>
          <Row label="ATT&CK">
            {alert.mitre.length ? (
              <ul className="space-y-1">
                {alert.mitre.map((t) => (
                  <li key={t.id} className="flex items-center gap-2">
                    <MitreTag technique={t} />
                    <span className="text-xs">
                      {t.name} <span className="text-ink-3">· {t.tactic}</span>
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-ink-3">No technique mapped</span>
            )}
          </Row>
          <Row label="Owner">{alert.assignee ?? <span className="text-ink-3">Unassigned</span>}</Row>
          <Row label="Incident">
            {alert.incidentId ? (
              <span className="font-mono text-xs text-accent">{alert.incidentId}</span>
            ) : (
              <span className="text-ink-3">Not linked to an incident</span>
            )}
          </Row>
        </dl>
      </div>
    </aside>
  );
}

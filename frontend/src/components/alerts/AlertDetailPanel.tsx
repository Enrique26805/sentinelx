import { X } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { setAlertStatus } from "@/app/actions";
import { ConfidenceBar } from "@/components/ui/ConfidenceBar";
import { MitreTag } from "@/components/ui/MitreTag";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusPill } from "@/components/ui/StatusPill";
import { SubmitButton } from "@/components/ui/SubmitButton";
import {
  alertConfidence,
  alertDescription,
  alertEventCount,
  alertHosts,
  alertIps,
  otherDetails,
} from "@/lib/api/alert-details";
import { alertQueryToSearch } from "@/lib/api/query-string";
import { alertRef, incidentRef, type Alert, type AlertQuery, type AlertStatus } from "@/lib/api/types";
import { formatDateTime, labelFor } from "@/lib/format";
import { tacticFor } from "@/lib/mitre";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-ink-3">{label}</dt>
      <dd className="min-w-0 break-words text-ink-2">{children}</dd>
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

/** The status changes an analyst can make from each status. */
const NEXT_STATUSES: Record<AlertStatus, { to: AlertStatus; label: string }[]> = {
  new: [
    { to: "triaged", label: "Mark triaged" },
    { to: "closed", label: "Close" },
  ],
  triaged: [{ to: "closed", label: "Close" }],
  closed: [{ to: "new", label: "Reopen" }],
};

/** Details for the selected alert, shown beside the queue. */
export function AlertDetailPanel({ alert, query }: { alert: Alert; query: AlertQuery }) {
  const description = alertDescription(alert);
  const confidence = alertConfidence(alert);
  const extra = otherDetails(alert);
  return (
    <aside
      aria-label={`Alert ${alertRef(alert.id)}`}
      className="rounded-lg border border-line bg-surface xl:sticky xl:top-20"
    >
      <div className="flex items-start gap-3 border-b border-line p-4">
        <div className="min-w-0 space-y-2">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusPill status={alert.status} />
            <span className="font-mono text-xs text-ink-3">{alertRef(alert.id)}</span>
          </div>
          <h2 className="text-base leading-snug font-semibold">{alert.summary}</h2>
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
        {description ? <p className="text-sm leading-relaxed text-ink-2">{description}</p> : null}
        <div className="flex flex-wrap gap-2">
          {NEXT_STATUSES[alert.status].map(({ to, label }) => (
            <form key={to} action={setAlertStatus.bind(null, alert.id, to)}>
              <SubmitButton>{label}</SubmitButton>
            </form>
          ))}
        </div>
        <dl className="divide-y divide-line/60">
          <Row label="Source">
            {labelFor(alert.source)} · <span className="font-mono text-xs">{alert.rule}</span>
          </Row>
          {confidence !== null ? (
            <Row label="Confidence">
              <ConfidenceBar value={confidence} />
            </Row>
          ) : null}
          <Row label="Events">{alertEventCount(alert)}</Row>
          <Row label="First seen">{formatDateTime(alert.first_seen)}</Row>
          <Row label="Last seen">{formatDateTime(alert.last_seen)}</Row>
          <Row label="Users">
            <Mono items={alert.users} />
          </Row>
          <Row label="IPs">
            <Mono items={alertIps(alert)} />
          </Row>
          <Row label="Hosts">
            <Mono items={alertHosts(alert)} />
          </Row>
          <Row label="ATT&CK">
            {alert.techniques.length ? (
              <ul className="space-y-1">
                {alert.techniques.map((t) => (
                  <li key={t.id} className="flex items-center gap-2">
                    <MitreTag technique={t} />
                    <span className="text-xs">
                      {t.name}
                      {tacticFor(t.id) ? <span className="text-ink-3"> · {tacticFor(t.id)}</span> : null}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-ink-3">No technique mapped</span>
            )}
          </Row>
          <Row label="Incident">
            {alert.incident_id ? (
              <Link href={`/incidents/${alert.incident_id}`} className="font-mono text-xs text-accent hover:underline">
                {incidentRef(alert.incident_id)}
              </Link>
            ) : (
              <span className="text-ink-3">Not linked to an incident</span>
            )}
          </Row>
          {extra.map(([key, value]) => (
            <Row key={key} label={labelFor(key)}>
              <span className="font-mono text-xs">{value}</span>
            </Row>
          ))}
        </dl>
      </div>
    </aside>
  );
}

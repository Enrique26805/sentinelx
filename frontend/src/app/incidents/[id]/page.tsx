import { ArrowLeft } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense, type ReactNode } from "react";
import { IncidentControls } from "@/components/incidents/IncidentControls";
import { NoteForm } from "@/components/incidents/NoteForm";
import { Timeline } from "@/components/incidents/Timeline";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { MitreTag } from "@/components/ui/MitreTag";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatusPill } from "@/components/ui/StatusPill";
import { getApi } from "@/lib/api";
import { parseId } from "@/lib/api/filters";
import { involvedEntities, techniquesByTactic } from "@/lib/api/incident-insights";
import { VerdictBadge } from "@/components/investigations/VerdictBadge";
import {
  alertRef,
  incidentRef,
  investigationRef,
  type CaseFile,
  type Incident,
  type InvestigationSummary,
} from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

export const metadata: Metadata = { title: "Incident" };

type Params = Promise<{ id: string }>;

export default function IncidentPage({ params }: { params: Params }) {
  return (
    <>
      <PageHeader
        title="Incident"
        actions={
          <Link href="/incidents" className="inline-flex items-center gap-1.5 text-xs text-ink-3 hover:text-ink">
            <ArrowLeft className="size-3.5" /> All incidents
          </Link>
        }
      />
      <main className="p-6">
        <Suspense fallback={<IncidentSkeleton />}>
          <IncidentDetail params={params} />
        </Suspense>
      </main>
    </>
  );
}

async function IncidentDetail({ params }: { params: Params }) {
  const id = parseId((await params).id);
  if (id === null) notFound();
  const api = await getApi();
  const [incident, timeline, investigations] = await Promise.all([
    api.getIncident(id),
    api.getTimeline(id),
    api.listInvestigations({ incidentId: id }),
  ]);
  if (!incident) notFound();
  const caseFile = incident.case_ref ? await api.getCase(incident.case_ref) : null;

  return (
    <div className="space-y-5">
      <IncidentHeader incident={incident} />
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-5">
          <Card title="Timeline" actions={<span className="text-xs text-ink-3">Alerts and team activity in time order</span>}>
            <Timeline entries={timeline?.entries ?? []} />
          </Card>
          <Card title="Add a note">
            <NoteForm incidentId={incident.id} />
          </Card>
        </div>
        <div className="space-y-5">
          {caseFile ? <CaseFileCard caseFile={caseFile} /> : null}
          <Investigations incident={incident} investigations={investigations.items} />
          <AttackCoverage incident={incident} />
          <Entities incident={incident} />
          <LinkedAlerts incident={incident} />
        </div>
      </div>
    </div>
  );
}

function IncidentHeader({ incident }: { incident: Incident }) {
  return (
    <section className="space-y-4 rounded-lg border border-line bg-surface p-5">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={incident.severity} />
        <StatusPill status={incident.status} />
        <span className="font-mono text-xs text-ink-3">{incidentRef(incident.id)}</span>
        {incident.case_ref ? (
          <span className="font-mono text-xs text-ink-3" title="Case in the incident response store">
            · Case {incident.case_ref}
          </span>
        ) : null}
        <span className="ml-auto text-xs text-ink-3">
          Opened {formatDateTime(incident.created_at)} · Updated {formatDateTime(incident.updated_at)}
        </span>
      </div>
      <div>
        <h2 className="text-xl font-semibold">{incident.title}</h2>
        {incident.description ? (
          <p className="mt-2 max-w-4xl text-sm leading-relaxed text-ink-2">{incident.description}</p>
        ) : null}
      </div>
      <IncidentControls incident={incident} />
    </section>
  );
}

/**
 * The case file in the incident response store (the MCP server's record),
 * with the response actions waiting for a decision.
 */
function CaseFileCard({ caseFile }: { caseFile: CaseFile }) {
  const pending = caseFile.approvals.filter((a) => a.status === "pending").length;
  return (
    <Card
      title={`Case file ${caseFile.id}`}
      actions={
        <Link href="/approvals" className="text-xs text-accent hover:underline">
          {pending ? `${pending} waiting for approval` : "Approvals"}
        </Link>
      }
    >
      <div className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={caseFile.severity} />
          <StatusPill status={caseFile.status} />
          <span className="text-xs text-ink-3">
            {caseFile.evidence.length} evidence · {caseFile.approvals.length} proposed actions
          </span>
        </div>
        {caseFile.severity_rationale ? <p className="text-xs text-ink-3">{caseFile.severity_rationale}</p> : null}
        <ul className="space-y-1.5 border-t border-line pt-3">
          {caseFile.notes.slice(-4).map((n, i) => (
            <li key={i} className="text-xs">
              <span className="text-ink-3">
                {formatDateTime(n.created_at)} · {n.author}:{" "}
              </span>
              <span className="text-ink-2">{n.note}</span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

/** Investigations linked to this incident, and a button to start one pre-filled with its entities. */
function Investigations({
  incident,
  investigations,
}: {
  incident: Incident;
  investigations: InvestigationSummary[];
}) {
  const { users, ips } = involvedEntities(incident.alerts);
  const params = new URLSearchParams({ incident: String(incident.id), request: `Investigate ${incident.title}` });
  if (ips[0]) params.set("ip", ips[0]);
  if (users[0]) params.set("user", users[0]);
  return (
    <Card
      title="Investigations"
      bodyClassName="p-0"
      actions={
        <Link href={`/investigations/new?${params}`} className="text-xs text-accent hover:underline">
          Investigate
        </Link>
      }
    >
      {investigations.length === 0 ? (
        <p className="p-4 text-sm text-ink-3">None yet.</p>
      ) : (
        <ul className="divide-y divide-line">
          {investigations.map((i) => (
            <li key={i.id} className="flex items-center gap-2 px-4 py-2.5">
              <Link href={`/investigations/${i.id}`} className="font-mono text-xs text-accent hover:underline">
                {investigationRef(i.id)}
              </Link>
              <StatusPill status={i.status} />
              {i.verdict ? <VerdictBadge verdict={i.verdict} /> : null}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function AttackCoverage({ incident }: { incident: Incident }) {
  const groups = techniquesByTactic(incident.alerts);
  return (
    <Card title="MITRE ATT&CK">
      {groups.length === 0 ? (
        <p className="text-sm text-ink-3">No techniques mapped yet.</p>
      ) : (
        <ol className="space-y-3">
          {groups.map(({ tactic, techniques }) => (
            <li key={tactic}>
              <div className="text-[11px] font-semibold tracking-wide text-ink-3 uppercase">{tactic}</div>
              <ul className="mt-1 space-y-1">
                {techniques.map((t) => (
                  <li key={t.id} className="flex items-center gap-2 text-sm text-ink-2">
                    <MitreTag technique={t} /> {t.name}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}

function EntityRow({ label, items }: { label: string; items: string[] }): ReactNode {
  return (
    <div>
      <div className="text-[11px] font-semibold tracking-wide text-ink-3 uppercase">{label}</div>
      {items.length ? (
        <div className="mt-1 flex flex-wrap gap-1">
          {items.map((i) => (
            <span key={i} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
              {i}
            </span>
          ))}
        </div>
      ) : (
        <p className="mt-1 text-xs text-ink-3">None</p>
      )}
    </div>
  );
}

function Entities({ incident }: { incident: Incident }) {
  const { users, ips, hosts } = involvedEntities(incident.alerts);
  return (
    <Card title="Involved entities">
      <div className="space-y-3">
        <EntityRow label="Users" items={users} />
        <EntityRow label="IP addresses" items={ips} />
        <EntityRow label="Hosts" items={hosts} />
      </div>
    </Card>
  );
}

function LinkedAlerts({ incident }: { incident: Incident }) {
  return (
    <Card title={`Linked alerts (${incident.alerts.length})`} bodyClassName="p-0">
      {incident.alerts.length === 0 ? (
        <p className="p-4 text-sm text-ink-3">No alerts linked.</p>
      ) : (
        <ul className="divide-y divide-line">
          {incident.alerts.map((alert) => (
            <li key={alert.id} className="px-4 py-3">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={alert.severity} />
                <Link href={`/alerts?alert=${alert.id}`} className="font-mono text-xs text-accent hover:underline">
                  {alertRef(alert.id)}
                </Link>
              </div>
              <p className="mt-1 text-sm text-ink-2">{alert.summary}</p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function IncidentSkeleton() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading incident">
      <Skeleton className="h-44 w-full rounded-lg" />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Skeleton className="h-[480px] rounded-lg" />
        <Skeleton className="h-[480px] rounded-lg" />
      </div>
    </div>
  );
}

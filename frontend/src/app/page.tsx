import { ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { VerdictBadge } from "@/components/investigations/VerdictBadge";
import { PageHeader } from "@/components/layout/PageHeader";
import { DailyAlertsChart } from "@/components/overview/DailyAlertsChart";
import { BarList } from "@/components/ui/BarList";
import { Card } from "@/components/ui/Card";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatTile } from "@/components/ui/StatTile";
import { StatusPill } from "@/components/ui/StatusPill";
import { getApi } from "@/lib/api";
import { alertsPerDay, kpis, tacticCounts, topEntities } from "@/lib/api/overview";
import { incidentRef, investigationRef } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

export const metadata: Metadata = { title: "Overview" };

/** The SOC at a glance: what needs attention now, and where the activity is. */
export default function OverviewPage() {
  return (
    <>
      <PageHeader title="Overview" subtitle="What needs attention, and where the activity is" />
      <main className="p-6">
        <Suspense fallback={<OverviewSkeleton />}>
          <Overview />
        </Suspense>
      </main>
    </>
  );
}

async function Overview() {
  const api = await getApi();
  const [alerts, incidents, investigations, pendingApprovals] = await Promise.all([
    api.listAlerts(),
    api.listIncidents(),
    api.listInvestigations(),
    api.listApprovals("pending").catch(() => []),
  ]);
  const k = kpis(alerts.items, incidents.items, investigations.items);
  const entities = topEntities(alerts.items);
  const tactics = tacticCounts(alerts.items);

  return (
    <div className="space-y-5">
      {pendingApprovals.length ? (
        <Link
          href="/approvals"
          className="flex items-center gap-3 rounded-lg border border-sev-high/40 bg-sev-high/5 px-4 py-3 text-sm hover:bg-sev-high/10"
        >
          <ShieldAlert className="size-4 text-sev-high" aria-hidden />
          <span>
            <span className="font-semibold">{pendingApprovals.length}</span> response{" "}
            {pendingApprovals.length === 1 ? "action is" : "actions are"} waiting for a decision
          </span>
          <span className="ml-auto text-xs text-sev-high">Review</span>
        </Link>
      ) : null}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatTile label="Open alerts" value={k.openAlerts} href="/alerts?status=new,triaged" />
        <StatTile
          label="Critical open alerts"
          value={k.criticalOpenAlerts}
          tone="critical"
          href="/alerts?severity=critical&status=new,triaged"
        />
        <StatTile label="Not yet triaged" value={k.untriagedAlerts} href="/alerts?status=new" />
        <StatTile label="Open incidents" value={k.openIncidents} href="/incidents?status=open,investigating,contained" />
        <StatTile label="Investigations running" value={k.investigationsRunning} href="/investigations" />
        <StatTile label="Malicious verdicts" value={k.maliciousVerdicts} tone="critical" href="/investigations" />
      </div>

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Card title="Alerts per day" actions={<span className="text-xs text-ink-3">UTC · hover a bar for severities</span>}>
          <DailyAlertsChart days={alertsPerDay(alerts.items)} />
        </Card>
        <Card title="Most alerted entities" actions={<span className="text-xs text-ink-3">Open alerts</span>}>
          <BarList
            unit="alerts"
            items={entities.map((e) => ({
              key: `${e.kind}:${e.value}`,
              label: (
                <span>
                  <span className="font-mono">{e.value}</span>
                  <span className="ml-1.5 text-[11px] text-ink-3">{e.kind === "ip" ? "IP" : "user"}</span>
                </span>
              ),
              value: e.count,
              href: `/alerts?q=${encodeURIComponent(e.value)}`,
            }))}
          />
        </Card>
      </div>

      <div className="grid items-start gap-5 lg:grid-cols-3">
        <Card title="ATT&CK tactics in open alerts">
          <BarList unit="alerts" items={tactics.map((t) => ({ key: t.tactic, label: t.tactic, value: t.count }))} />
        </Card>
        <Card title="Latest incidents" bodyClassName="p-0" actions={<Link href="/incidents" className="text-xs text-accent hover:underline">All</Link>}>
          <ul className="divide-y divide-line">
            {incidents.items.slice(0, 5).map((i) => (
              <li key={i.id} className="px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={i.severity} />
                  <StatusPill status={i.status} />
                  <span className="ml-auto font-mono text-[11px] text-ink-3">{incidentRef(i.id)}</span>
                </div>
                <Link href={`/incidents/${i.id}`} className="mt-1 block text-sm text-ink hover:text-accent">
                  {i.title}
                </Link>
              </li>
            ))}
            {incidents.items.length === 0 ? <li className="px-4 py-3 text-sm text-ink-3">No incidents.</li> : null}
          </ul>
        </Card>
        <Card
          title="Latest investigations"
          bodyClassName="p-0"
          actions={<Link href="/investigations" className="text-xs text-accent hover:underline">All</Link>}
        >
          <ul className="divide-y divide-line">
            {investigations.items.slice(0, 5).map((i) => (
              <li key={i.id} className="px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <StatusPill status={i.status} />
                  {i.verdict ? <VerdictBadge verdict={i.verdict} /> : null}
                  <span className="ml-auto font-mono text-[11px] text-ink-3">{investigationRef(i.id)}</span>
                </div>
                <Link href={`/investigations/${i.id}`} className="mt-1 block truncate text-sm text-ink hover:text-accent">
                  {i.request || "Investigation"}
                </Link>
                <div className="text-[11px] text-ink-3">{formatDateTime(i.created_at)}</div>
              </li>
            ))}
            {investigations.items.length === 0 ? (
              <li className="px-4 py-3 text-sm text-ink-3">No investigations.</li>
            ) : null}
          </ul>
        </Card>
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading overview">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-[92px] rounded-lg" />
        ))}
      </div>
      <Skeleton className="h-72 rounded-lg" />
    </div>
  );
}

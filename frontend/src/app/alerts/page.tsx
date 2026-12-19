import type { Metadata } from "next";
import { Suspense } from "react";
import { AlertDetailPanel } from "@/components/alerts/AlertDetailPanel";
import { AlertFilters } from "@/components/alerts/AlertFilters";
import { AlertTable } from "@/components/alerts/AlertTable";
import { SeveritySummary } from "@/components/alerts/SeveritySummary";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import { parseAlertQuery } from "@/lib/api/filters";
import { formatDateTime } from "@/lib/format";

export const metadata: Metadata = { title: "Alert queue" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

/**
 * The alert queue: every signal from detection rules, the anomaly model and
 * threat intelligence, worst first. The page shell renders instantly; the
 * data streams in inside <Suspense> because it depends on the request.
 */
export default function AlertsPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader title="Alert queue" subtitle="Triage signals from detections, anomaly models and threat intel" />
      <main className="space-y-5 p-6">
        <Suspense fallback={<QueueSkeleton />}>
          <AlertQueue searchParams={searchParams} />
        </Suspense>
      </main>
    </>
  );
}

async function AlertQueue({ searchParams }: { searchParams: SearchParams }) {
  const params = await searchParams;
  const query = parseAlertQuery(params);
  const selectedId = typeof params.alert === "string" ? params.alert : undefined;

  const api = await getApi();
  const [list, selected] = await Promise.all([
    api.listAlerts(query),
    selectedId ? api.getAlert(selectedId) : Promise.resolve(null),
  ]);

  return (
    <>
      <SeveritySummary counts={list.openBySeverity} query={query} />
      <AlertFilters query={query} />
      <div className={selected ? "grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_400px]" : ""}>
        <Card
          bodyClassName="p-0"
          title={
            <>
              {list.total} {list.total === 1 ? "alert" : "alerts"}
            </>
          }
          actions={<span className="text-xs text-ink-3">Data as of {formatDateTime(list.asOf)}</span>}
        >
          <AlertTable alerts={list.items} asOf={list.asOf} query={query} selectedId={selected?.id} />
        </Card>
        {selected ? <AlertDetailPanel alert={selected} query={query} /> : null}
      </div>
    </>
  );
}

function QueueSkeleton() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading alerts">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="h-[86px] rounded-lg" />
        ))}
      </div>
      <Skeleton className="h-9 w-full" />
      <Skeleton className="h-96 w-full rounded-lg" />
    </div>
  );
}

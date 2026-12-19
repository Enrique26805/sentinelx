import type { Metadata } from "next";
import { Suspense } from "react";
import { IncidentFilters } from "@/components/incidents/IncidentFilters";
import { IncidentTable } from "@/components/incidents/IncidentTable";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import { parseIncidentQuery } from "@/lib/api/filters";

export const metadata: Metadata = { title: "Incidents" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

export default function IncidentsPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader title="Incidents" subtitle="Cases built from related alerts, with their evidence and history" />
      <main className="space-y-5 p-6">
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <IncidentList searchParams={searchParams} />
        </Suspense>
      </main>
    </>
  );
}

async function IncidentList({ searchParams }: { searchParams: SearchParams }) {
  const query = parseIncidentQuery(await searchParams);
  const api = await getApi();
  const list = await api.listIncidents(query);
  return (
    <>
      <IncidentFilters query={query} />
      <Card
        bodyClassName="p-0"
        title={`${list.total} ${list.total === 1 ? "incident" : "incidents"}`}
      >
        <IncidentTable incidents={list.items} asOf={list.asOf} />
      </Card>
    </>
  );
}

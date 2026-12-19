import type { Metadata } from "next";
import { Suspense } from "react";
import { NewInvestigationForm } from "@/components/investigations/NewInvestigationForm";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { parseId } from "@/lib/api/filters";

export const metadata: Metadata = { title: "New investigation" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

const text = (v: string | string[] | undefined) => (typeof v === "string" ? v.slice(0, 2000) : undefined);

/** The form can be pre-filled from a link, e.g. from an incident page. */
export default function NewInvestigationPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader title="New investigation" subtitle="Collect evidence across every MCP server" />
      <main className="max-w-3xl p-6">
        <Card>
          <Suspense fallback={<Skeleton className="h-96 w-full" />}>
            <Form searchParams={searchParams} />
          </Suspense>
        </Card>
      </main>
    </>
  );
}

async function Form({ searchParams }: { searchParams: SearchParams }) {
  const params = await searchParams;
  return (
    <NewInvestigationForm
      defaults={{
        request: text(params.request),
        targetIp: text(params.ip),
        targetUser: text(params.user),
        incidentId: parseId(params.incident) ?? undefined,
      }}
    />
  );
}

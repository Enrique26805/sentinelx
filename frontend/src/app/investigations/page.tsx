import { Plus } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { InvestigationTable } from "@/components/investigations/InvestigationTable";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";

export const metadata: Metadata = { title: "Investigations" };

export default function InvestigationsPage() {
  return (
    <>
      <PageHeader
        title="Investigations"
        subtitle="Evidence-backed investigations by the engine or the AI agent"
        actions={
          <Link
            href="/investigations/new"
            className="inline-flex h-8 items-center gap-1.5 rounded-md bg-accent-strong px-3 text-xs font-medium text-white hover:bg-accent-stronger"
          >
            <Plus className="size-3.5" /> New investigation
          </Link>
        }
      />
      <main className="p-6">
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <InvestigationList />
        </Suspense>
      </main>
    </>
  );
}

async function InvestigationList() {
  const api = await getApi();
  const list = await api.listInvestigations();
  return (
    <Card bodyClassName="p-0" title={`${list.total} ${list.total === 1 ? "investigation" : "investigations"}`}>
      <InvestigationTable investigations={list.items} />
    </Card>
  );
}

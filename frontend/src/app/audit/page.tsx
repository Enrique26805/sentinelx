import type { Metadata } from "next";
import { Suspense } from "react";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

export const metadata: Metadata = { title: "Audit log" };

/** Who did what, newest first. The backend writes it; nobody can edit it. */
export default function AuditPage() {
  return (
    <>
      <PageHeader title="Audit log" subtitle="Every change, investigation and decision, with who made it" />
      <main className="p-6">
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <AuditTable />
        </Suspense>
      </main>
    </>
  );
}

function detailText(detail: Record<string, unknown>): string {
  return Object.entries(detail)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join("  ");
}

async function AuditTable() {
  const api = await getApi();
  const events = await api.listAudit(100);
  if (events === null) {
    return (
      <Card>
        <EmptyState title="Only admins can read the audit log">
          The dashboard is connected with a lower role. Give it an admin API key to see this page.
        </EmptyState>
      </Card>
    );
  }
  return (
    <Card title={`${events.length} most recent events`} bodyClassName="p-0">
      {events.length === 0 ? (
        <EmptyState title="No events yet" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] text-left text-sm">
            <thead className="border-b border-line text-[11px] tracking-wide text-ink-3 uppercase">
              <tr>
                <th scope="col" className="px-4 py-2.5 font-medium">When</th>
                <th scope="col" className="px-4 py-2.5 font-medium">Who</th>
                <th scope="col" className="px-4 py-2.5 font-medium">Action</th>
                <th scope="col" className="px-4 py-2.5 font-medium">Target</th>
                <th scope="col" className="px-4 py-2.5 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {events.map((e) => (
                <tr key={e.id} className="align-top hover:bg-surface-2">
                  <td className="px-4 py-2.5 text-xs whitespace-nowrap text-ink-3">{formatDateTime(e.created_at)}</td>
                  <td className="px-4 py-2.5 text-xs">
                    <span className="text-ink">{e.actor}</span> <span className="text-ink-3">({e.role})</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-ink-2">{e.action}</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-ink-2">{e.target}</td>
                  <td className="max-w-md px-4 py-2.5 font-mono text-[11px] break-words text-ink-3">
                    {detailText(e.detail)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

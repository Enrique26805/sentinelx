import clsx from "clsx";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { ApprovalCard } from "@/components/approvals/ApprovalCard";
import { PageHeader } from "@/components/layout/PageHeader";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import { APPROVAL_STATUSES, hasRole, type ApprovalStatus } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

export const metadata: Metadata = { title: "Approvals" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

/**
 * The human-in-the-loop screen. Investigations and the AI agent may only
 * request response actions; a person decides each one here.
 */
export default function ApprovalsPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader
        title="Approvals"
        subtitle="Response actions proposed by investigations. SentinelX carries out nothing itself."
      />
      <main className="max-w-5xl space-y-5 p-6">
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <ApprovalList searchParams={searchParams} />
        </Suspense>
      </main>
    </>
  );
}

async function ApprovalList({ searchParams }: { searchParams: SearchParams }) {
  const raw = (await searchParams).status;
  const status: ApprovalStatus = (APPROVAL_STATUSES as readonly string[]).includes(String(raw))
    ? (raw as ApprovalStatus)
    : "pending";
  const api = await getApi();
  const [approvals, everything, me, incidents] = await Promise.all([
    api.listApprovals(status),
    api.listApprovals(),
    api.whoAmI().catch(() => null),
    api.listIncidents(),
  ]);
  const canDecide = me ? hasRole(me.role, "admin") : false;
  // Approvals belong to case files; find the dashboard incident linked to each case.
  const incidentForCase = new Map(
    incidents.items.filter((i) => i.case_ref).map((i) => [i.case_ref as string, i.id]),
  );
  const count = (s: ApprovalStatus) => everything.filter((a) => a.status === s).length;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Approval status">
        {APPROVAL_STATUSES.map((s) => (
          <Link
            key={s}
            href={s === "pending" ? "/approvals" : `/approvals?status=${s}`}
            role="tab"
            aria-selected={s === status}
            className={clsx(
              "rounded-md border px-3 py-1.5 text-sm",
              s === status ? "border-accent/60 bg-accent/10 text-accent" : "border-line text-ink-2 hover:text-ink",
            )}
          >
            {labelFor(s)} <span className="ml-1 text-xs tabular-nums opacity-80">{count(s)}</span>
          </Link>
        ))}
        {me ? (
          <span className="ml-auto text-xs text-ink-3">
            Deciding as {me.name} ({me.role})
          </span>
        ) : null}
      </div>
      {approvals.length === 0 ? (
        <div className="rounded-lg border border-line bg-surface">
          <EmptyState title={status === "pending" ? "Nothing is waiting for a decision" : `No ${status} actions`}>
            Investigations that file a case add their proposed actions here.
          </EmptyState>
        </div>
      ) : (
        <div className="space-y-3">
          {approvals.map((a) => (
            <ApprovalCard
              key={a.id}
              approval={a}
              canDecide={canDecide}
              incidentId={incidentForCase.get(a.incident_id)}
            />
          ))}
        </div>
      )}
    </>
  );
}

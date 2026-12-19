import { ArrowLeft, XOctagon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { LiveProgress } from "@/components/investigations/LiveProgress";
import { ReportView } from "@/components/investigations/ReportView";
import { PageHeader } from "@/components/layout/PageHeader";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatusPill } from "@/components/ui/StatusPill";
import { getApi } from "@/lib/api";
import { parseId } from "@/lib/api/filters";
import { incidentRef, investigationRef, type Investigation } from "@/lib/api/types";
import { formatDateTime, formatDuration, labelFor } from "@/lib/format";

export const metadata: Metadata = { title: "Investigation" };

type Params = Promise<{ id: string }>;

export default function InvestigationPage({ params }: { params: Params }) {
  return (
    <>
      <PageHeader
        title="Investigation"
        actions={
          <Link href="/investigations" className="inline-flex items-center gap-1.5 text-xs text-ink-3 hover:text-ink">
            <ArrowLeft className="size-3.5" /> All investigations
          </Link>
        }
      />
      <main className="p-6">
        <Suspense fallback={<Skeleton className="h-[600px] w-full rounded-lg" />}>
          <InvestigationDetail params={params} />
        </Suspense>
      </main>
    </>
  );
}

async function InvestigationDetail({ params }: { params: Params }) {
  const id = parseId((await params).id);
  if (id === null) notFound();
  const api = await getApi();
  const investigation = await api.getInvestigation(id);
  if (!investigation) notFound();

  return (
    <div className="space-y-5">
      <Header investigation={investigation} />
      {investigation.error ? (
        <div role="alert" className="flex items-start gap-3 rounded-lg border border-sev-critical/40 bg-sev-critical/5 p-4">
          <XOctagon className="mt-0.5 size-5 shrink-0 text-sev-critical" aria-hidden />
          <div>
            <p className="text-sm font-medium">The investigation failed</p>
            <p className="mt-0.5 font-mono text-xs text-ink-2">{investigation.error}</p>
            {investigation.mode === "agent" ? (
              <p className="mt-1 text-xs text-ink-3">
                Agent mode needs a local Ollama model on the backend machine. The engine mode needs no AI model.
              </p>
            ) : null}
          </div>
        </div>
      ) : null}
      <ReportView investigation={investigation} />
      {/* key: when the status changes (after router.refresh), start the live view afresh. */}
      <LiveProgress
        key={investigation.status}
        investigationId={investigation.id}
        status={investigation.status}
        steps={investigation.steps}
        evidence={investigation.evidence}
      />
    </div>
  );
}

function Header({ investigation: i }: { investigation: Investigation }) {
  const duration = formatDuration(i.started_at, i.finished_at);
  return (
    <section className="space-y-3 rounded-lg border border-line bg-surface p-5">
      <div className="flex flex-wrap items-center gap-2 text-xs text-ink-3">
        <StatusPill status={i.status} />
        <span className="font-mono">{investigationRef(i.id)}</span>
        <span>· {labelFor(i.mode)}</span>
        {i.incident_id ? (
          <>
            <span>·</span>
            <Link href={`/incidents/${i.incident_id}`} className="font-mono text-accent hover:underline">
              {incidentRef(i.incident_id)}
            </Link>
          </>
        ) : null}
        {i.case_ref ? <span>· Case {i.case_ref}</span> : null}
        <span className="ml-auto">
          Started {formatDateTime(i.created_at)}
          {duration ? ` · took ${duration}` : ""}
        </span>
      </div>
      <h2 className="text-lg font-semibold">{i.request || "Investigation"}</h2>
      <div className="flex flex-wrap gap-1.5">
        {i.target_ip ? (
          <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-xs text-ink-2">IP {i.target_ip}</span>
        ) : null}
        {i.target_user ? (
          <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-xs text-ink-2">user {i.target_user}</span>
        ) : null}
      </div>
    </section>
  );
}

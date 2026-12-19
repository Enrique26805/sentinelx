import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { PageHeader } from "@/components/layout/PageHeader";
import { KnowledgeResults } from "@/components/knowledge/KnowledgeResults";
import { KnowledgeSearchForm } from "@/components/knowledge/KnowledgeSearchForm";
import { AnomalyTable } from "@/components/threats/AnomalyTable";
import { IntelLookupForm, IntelResultCard } from "@/components/threats/IntelLookup";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import { EXAMPLE_INDICATORS } from "@/lib/api/mock/threats";
import { INDICATOR_TYPES, validateIndicator, type IndicatorType } from "@/lib/api/threats";

export const metadata: Metadata = { title: "Anomalies, intel & knowledge" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

export default function ThreatsPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader
        title="Anomalies, intel & knowledge"
        subtitle="What the anomaly model flagged, what intelligence says about an indicator, and what the playbooks say"
      />
      <main className="space-y-5 p-6">
        <Suspense fallback={<Skeleton className="h-48 w-full rounded-lg" />}>
          <Lookup searchParams={searchParams} />
        </Suspense>
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <Anomalies />
        </Suspense>
        <Suspense fallback={<Skeleton className="h-48 w-full rounded-lg" />}>
          <Knowledge searchParams={searchParams} />
        </Suspense>
      </main>
    </>
  );
}

function NotOffered({ what }: { what: string }) {
  return (
    <p className="text-sm text-ink-3">
      The connected backend does not offer {what} over its API yet. It is available to investigations through the
      MCP servers, and this panel will fill in once the backend adds the endpoint.
    </p>
  );
}

async function Lookup({ searchParams }: { searchParams: SearchParams }) {
  const params = await searchParams;
  const typeRaw = typeof params.type === "string" ? params.type : "ip";
  const type: IndicatorType = (INDICATOR_TYPES as readonly string[]).includes(typeRaw)
    ? (typeRaw as IndicatorType)
    : "ip";
  const value = typeof params.value === "string" ? params.value.trim().slice(0, 200) : "";
  const error = value ? validateIndicator(type, value) : null;

  const api = await getApi();
  const result = value && !error ? await api.lookupIndicator(type, value) : undefined;

  return (
    <Card title="Threat-intelligence lookup">
      <div className="space-y-4">
        <IntelLookupForm type={type} value={value} />
        {error ? (
          <p role="alert" className="text-sm text-sev-critical">
            {error}
          </p>
        ) : null}
        {result === null ? <NotOffered what="threat-intelligence lookups" /> : null}
        {result ? <IntelResultCard result={result} /> : null}
        {api.kind === "mock" && !value ? (
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-ink-3">
            Try:
            {EXAMPLE_INDICATORS.slice(0, 6).map((e) => (
              <Link
                key={`${e.type}:${e.value}`}
                href={`/threats?type=${e.type}&value=${encodeURIComponent(e.value)}`}
                className="max-w-56 truncate rounded border border-line px-1.5 py-0.5 font-mono text-ink-2 hover:border-accent/60"
              >
                {e.value}
              </Link>
            ))}
          </div>
        ) : null}
      </div>
    </Card>
  );
}

async function Anomalies() {
  const api = await getApi();
  const report = await api.getAnomalies();
  if (!report) {
    return (
      <Card title="Anomalies">
        <NotOffered what="anomaly scores" />
      </Card>
    );
  }
  return (
    <Card
      title={`Anomalies (${report.anomalous_windows} of ${report.windows_scored} hourly windows)`}
      bodyClassName="p-0"
      actions={<span className="text-xs text-ink-3">Threshold {report.threshold.toFixed(3)}</span>}
    >
      <div className="space-y-1 border-b border-line px-4 py-3">
        <p className="text-sm text-ink-2">{report.interpretation}</p>
        {report.model_card ? <ModelCard card={report.model_card} /> : null}
      </div>
      <AnomalyTable report={report} />
    </Card>
  );
}

/** A short description of the model, so the scores can be judged. */
function ModelCard({ card }: { card: Record<string, unknown> }) {
  const features = Array.isArray(card.feature_names) ? card.feature_names.length : null;
  const parts = [
    typeof card.model === "string" ? card.model : null,
    typeof card.window === "string" ? `one window = ${card.window}` : null,
    typeof card.training_windows === "number" ? `trained on ${card.training_windows} windows` : null,
    features ? `${features} features` : null,
  ].filter(Boolean);
  return <p className="text-xs text-ink-3">Model: {parts.join(" · ")}</p>;
}

async function Knowledge({ searchParams }: { searchParams: SearchParams }) {
  const q = (await searchParams).q;
  const query = typeof q === "string" ? q.trim().slice(0, 300) : "";
  const api = await getApi();
  const result = query ? await api.searchKnowledge(query, 6) : undefined;
  return (
    <Card title="Security knowledge (RAG)">
      <div className="space-y-4">
        <KnowledgeSearchForm query={query} />
        {result === null ? <NotOffered what="knowledge search" /> : null}
        {result && result.count === 0 ? <p className="text-sm text-ink-3">No passages matched.</p> : null}
        {result && result.count > 0 ? <KnowledgeResults passages={result.results} notice={result.notice} /> : null}
        {!query ? (
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-ink-3">
            Try:
            {["How do I respond to password spraying?", "encoded powershell", "data exfiltration to cloud storage"].map(
              (example) => (
                <Link
                  key={example}
                  href={`/threats?q=${encodeURIComponent(example)}`}
                  className="rounded border border-line px-1.5 py-0.5 text-ink-2 hover:border-accent/60"
                >
                  {example}
                </Link>
              ),
            )}
          </div>
        ) : null}
      </div>
    </Card>
  );
}

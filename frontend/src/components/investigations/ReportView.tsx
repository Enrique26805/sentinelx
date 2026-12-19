import { AlertTriangle, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { Card } from "@/components/ui/Card";
import { MitreTag } from "@/components/ui/MitreTag";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import type { AttackTimelineEntry, Investigation, InvestigationReport } from "@/lib/api/types";
import { formatDateTime, labelFor } from "@/lib/format";
import { TACTIC_ORDER } from "@/lib/mitre";
import { KnowledgeResults } from "@/components/knowledge/KnowledgeResults";
import { AgentPanel } from "./AgentPanel";
import { ConfidenceTag } from "./ConfidenceTag";
import { VerdictBadge } from "./VerdictBadge";

function Bullets({ items, empty }: { items: string[]; empty: string }) {
  if (!items.length) return <p className="text-sm text-ink-3">{empty}</p>;
  return (
    <ul className="list-disc space-y-1.5 pl-5 text-sm leading-relaxed text-ink-2 marker:text-ink-3">
      {items.map((item, i) => (
        <li key={i}>{item}</li>
      ))}
    </ul>
  );
}

/** Verdict, severity and score, with the points that add up to the score. */
function Assessment({ investigation, report }: { investigation: Investigation; report: InvestigationReport }) {
  return (
    <section className="space-y-4 rounded-lg border border-line bg-surface p-5">
      <div className="flex flex-wrap items-center gap-3">
        {investigation.verdict ? <VerdictBadge verdict={investigation.verdict} /> : null}
        {investigation.severity ? <SeverityBadge severity={investigation.severity} /> : null}
        {investigation.score != null ? (
          <span className="text-sm text-ink-2">
            Risk score <span className="font-mono font-semibold text-ink tabular-nums">{investigation.score}</span>
          </span>
        ) : null}
        {report.tool_calls != null ? <span className="text-xs text-ink-3">{report.tool_calls} tool calls</span> : null}
      </div>
      <p className="text-sm leading-relaxed text-ink">{report.summary}</p>
      {report.severity_rationale?.length ? (
        <div>
          <h3 className="text-[11px] font-semibold tracking-wide text-ink-3 uppercase">How the score was built</h3>
          <ul className="mt-1.5 grid gap-x-6 gap-y-1 sm:grid-cols-2">
            {report.severity_rationale.map((line, i) => {
              const match = /^([+-]\d+)\s+(.*)$/.exec(line);
              return (
                <li key={i} className="flex gap-2 text-sm text-ink-2">
                  <span className="w-9 text-right font-mono text-xs text-ink-3 tabular-nums">{match?.[1] ?? ""}</span>
                  <span>{match?.[2] ?? line}</span>
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}
      {report.unavailable_servers?.length ? (
        <p className="flex items-center gap-2 text-sm text-sev-medium">
          <AlertTriangle className="size-4" aria-hidden />
          Some sources were unavailable, so this result may be incomplete: {report.unavailable_servers.join(", ")}
        </p>
      ) : null}
    </section>
  );
}

/** Technique id -> full technique, so tags can show names, not just ids. */
function techniqueLookup(report: InvestigationReport) {
  const map = new Map((report.techniques ?? []).map((t) => [t.id, { id: t.id, name: t.name }]));
  return (id: string) => map.get(id) ?? { id, name: id };
}

function Findings({ report }: { report: InvestigationReport }) {
  const technique = techniqueLookup(report);
  const findings = [...(report.findings ?? [])].sort((a, b) => b.points - a.points);
  return (
    <Card title={`Findings (${findings.length})`} bodyClassName="p-0">
      {findings.length === 0 ? (
        <p className="p-4 text-sm text-ink-3">No findings.</p>
      ) : (
        <ul className="divide-y divide-line">
          {findings.map((f) => (
            <li key={f.id} className="space-y-1.5 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-ink-3">{f.id}</span>
                <span className="text-sm font-medium text-ink">{f.title}</span>
                <ConfidenceTag confidence={f.confidence} />
                {f.benign_context ? (
                  <span className="rounded bg-emerald-400/10 px-1.5 py-0.5 text-[10px] text-emerald-300 uppercase">
                    Benign context
                  </span>
                ) : null}
                <span className="ml-auto font-mono text-xs text-ink-3 tabular-nums">
                  {f.points > 0 ? `+${f.points}` : f.points} pts
                </span>
              </div>
              <p className="text-sm text-ink-2">{f.detail}</p>
              <div className="flex flex-wrap items-center gap-1.5">
                {(f.techniques ?? []).map((t) => (
                  <MitreTag key={t} technique={technique(t)} />
                ))}
                {(f.entities ?? []).map((e) => (
                  <span
                    key={`${e.type}:${e.value}`}
                    title={e.type}
                    className="max-w-56 truncate rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2"
                  >
                    {e.value}
                  </span>
                ))}
                {f.evidence_ids?.length ? (
                  <span className="text-[11px] text-ink-3">Evidence {f.evidence_ids.join(", ")}</span>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function AttackTimeline({ report }: { report: InvestigationReport }) {
  const entries: AttackTimelineEntry[] = report.timeline ?? [];
  const technique = techniqueLookup(report);
  if (!entries.length) return null;
  const sorted = [...entries].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  return (
    <Card title="What happened, in order">
      <ol className="relative space-y-3 border-l border-line pl-5">
        {sorted.map((e, i) => (
          <li key={i} className="relative">
            <span className="absolute top-1.5 -left-[25px] size-2.5 rounded-full border border-line-strong bg-surface-3" aria-hidden />
            <div className="flex flex-wrap items-baseline gap-x-2 text-xs text-ink-3">
              <time dateTime={e.timestamp} className="font-mono">
                {formatDateTime(e.timestamp)}
              </time>
              <span className="rounded bg-surface-3 px-1.5 text-[10px] uppercase">{labelFor(e.source)}</span>
              {e.host ? <span className="font-mono">{e.host}</span> : null}
              {e.actor ? <span className="font-mono">{e.actor}</span> : null}
              {e.technique ? <MitreTag technique={technique(e.technique)} /> : null}
            </div>
            <p className="mt-0.5 text-sm text-ink">{e.description}</p>
          </li>
        ))}
      </ol>
    </Card>
  );
}

function Techniques({ report }: { report: InvestigationReport }) {
  const techniques = report.techniques ?? [];
  if (!techniques.length) return null;
  const rank = (tactic: string) => {
    const i = TACTIC_ORDER.indexOf(tactic);
    return i === -1 ? 99 : i;
  };
  const sorted = [...techniques].sort((a, b) => rank(a.tactic) - rank(b.tactic) || a.id.localeCompare(b.id));
  return (
    <Card title="MITRE ATT&CK">
      <ul className="space-y-2">
        {sorted.map((t) => (
          <li key={t.id} className="flex items-start gap-2 text-sm">
            <MitreTag technique={t} />
            <div>
              <div className="text-ink-2">{t.name}</div>
              <div className="text-[11px] text-ink-3">{t.tactic}</div>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

/**
 * Response actions the investigation suggests. SentinelX never carries these
 * out itself: each one needs a person's approval.
 */
function ProposedActions({ report, caseRef }: { report: InvestigationReport; caseRef: string | null }) {
  const actions = report.proposed_actions ?? [];
  return (
    <Card
      title={`Proposed response actions (${actions.length})`}
      bodyClassName="p-0"
      actions={
        actions.length && caseRef ? (
          <Link href="/approvals" className="text-xs text-accent hover:underline">
            Decide in Approvals
          </Link>
        ) : null
      }
    >
      {actions.length === 0 ? (
        <p className="p-4 text-sm text-ink-3">No response actions proposed.</p>
      ) : (
        <ul className="divide-y divide-line">
          {actions.map((a, i) => (
            <li key={i} className="space-y-1 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldAlert className="size-4 text-sev-high" aria-hidden />
                <span className="text-sm font-medium text-ink">{labelFor(a.action)}</span>
                <span className="max-w-full truncate font-mono text-xs text-ink-2">{a.target}</span>
                {a.requires_approval ? (
                  <span className="ml-auto rounded bg-sev-high/10 px-1.5 py-0.5 text-[10px] font-medium text-sev-high uppercase">
                    Needs approval
                  </span>
                ) : null}
              </div>
              <p className="text-xs text-ink-3">{a.justification}</p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** The finished report: assessment, findings, timeline, facts vs hypotheses. */
export function ReportView({ investigation }: { investigation: Investigation }) {
  const report = investigation.report;
  if (!report) return null;
  return (
    <div className="space-y-5">
      <Assessment investigation={investigation} report={report} />
      {report.agent ? <AgentPanel agent={report.agent} /> : null}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-5">
          <Findings report={report} />
          <AttackTimeline report={report} />
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="Facts (from evidence)">
              <Bullets items={report.facts} empty="No facts recorded." />
            </Card>
            <Card title="Hypotheses (need checking)">
              <Bullets items={report.hypotheses} empty="No hypotheses: every statement above is backed by evidence." />
            </Card>
          </div>
          {report.knowledge?.length ? (
            <Card title={`Reference knowledge (${report.knowledge.length})`}>
              <KnowledgeResults
                passages={report.knowledge}
                notice="Retrieved from the knowledge base for the techniques found. This explains what the behaviour usually means; it is not evidence that it happened here."
              />
            </Card>
          ) : null}
        </div>
        <div className="space-y-5">
          <ProposedActions report={report} caseRef={investigation.case_ref} />
          <Techniques report={report} />
          <Card title="Recommended next steps">
            <Bullets items={report.recommended_actions} empty="None." />
          </Card>
          <Card title="Limitations">
            <Bullets items={report.limitations ?? []} empty="None recorded." />
          </Card>
        </div>
      </div>
    </div>
  );
}

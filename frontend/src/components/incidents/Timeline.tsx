import clsx from "clsx";
import {
  Activity,
  ArrowRightLeft,
  Bot,
  FilePlus2,
  FileSearch,
  Link2,
  MessageSquare,
  SignalHigh,
  Siren,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { SEVERITY_DOT } from "@/components/ui/SeverityBadge";
import { alertRef, investigationRef, type Severity, type TimelineEntry } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

const dayFormat = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  weekday: "short",
  day: "2-digit",
  month: "short",
  year: "numeric",
});
const timeFormat = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

/** Icons for the backend's note kinds. Unknown kinds fall back to a note icon. */
const NOTE_ICONS: Record<string, LucideIcon> = {
  created: FilePlus2,
  alert_linked: Link2,
  status_change: ArrowRightLeft,
  severity_change: SignalHigh,
  comment: MessageSquare,
};

/** Icons for the other kinds of timeline entry. */
const KIND_ICONS: Record<string, LucideIcon> = {
  alert: Siren,
  investigation: Bot,
  evidence: FileSearch,
  event: Activity,
};

/**
 * Entry kinds:
 * - alert: a detection fired (what the attacker did, as seen by a rule or model)
 * - event: a step of the attack reconstructed by an investigation
 * - evidence: a fact an investigation collected from an MCP server
 * - investigation: an investigation started, finished or failed
 * - note: what the team did (comments, status changes, linked alerts)
 */
function iconFor(entry: TimelineEntry): LucideIcon {
  if (entry.kind === "note") return NOTE_ICONS[entry.title.replace(/ /g, "_")] ?? MessageSquare;
  return KIND_ICONS[entry.kind] ?? MessageSquare;
}

/** Attack-side entries stand out; team activity is quieter. */
const PROMINENT = new Set(["alert", "event"]);

/** The backend writes alert titles as "<rule> alert (<severity>)". */
function severityOf(entry: TimelineEntry): Severity | null {
  const match = /\((critical|high|medium|low)\)$/.exec(entry.title);
  return match ? (match[1] as Severity) : null;
}

/** Group entries by UTC day, keeping their order. */
export function groupByDay(entries: TimelineEntry[]): [string, TimelineEntry[]][] {
  const groups: [string, TimelineEntry[]][] = [];
  for (const entry of entries) {
    const day = dayFormat.format(new Date(entry.timestamp));
    const last = groups.at(-1);
    if (last && last[0] === day) last[1].push(entry);
    else groups.push([day, [entry]]);
  }
  return groups;
}

/**
 * The incident timeline: alerts (what the attacker did) and notes (what the
 * team did) merged in time order, so anyone can replay the case.
 */
export function Timeline({ entries }: { entries: TimelineEntry[] }) {
  if (entries.length === 0) return <p className="text-sm text-ink-3">Nothing has happened yet.</p>;
  return (
    <div className="space-y-6">
      {groupByDay(entries).map(([day, items]) => (
        <section key={day} aria-label={day}>
          <h3 className="mb-3 text-[11px] font-semibold tracking-wide text-ink-3 uppercase">{day} · UTC</h3>
          <ol className="relative space-y-4 border-l border-line pl-6">
            {items.map((entry, index) => {
              const isAlert = entry.kind === "alert";
              const prominent = PROMINENT.has(entry.kind);
              const severity = isAlert ? severityOf(entry) : null;
              const Icon = iconFor(entry);
              return (
                // One investigation can add many events, so ref ids repeat: include the position.
                <li key={`${entry.kind}-${entry.ref_type}-${entry.ref_id}-${index}`} className="relative">
                  <span
                    className={clsx(
                      "absolute top-0.5 -left-[35px] grid size-[22px] place-items-center rounded-full border",
                      prominent ? "border-line-strong bg-surface-3" : "border-line bg-surface",
                    )}
                    aria-hidden
                  >
                    <Icon className={clsx("size-3", prominent ? "text-ink" : "text-ink-3")} />
                    {severity ? (
                      <span
                        className={clsx(
                          "absolute -right-0.5 -bottom-0.5 size-2 rounded-full ring-2 ring-surface",
                          SEVERITY_DOT[severity],
                        )}
                      />
                    ) : null}
                  </span>
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <time dateTime={entry.timestamp} className="font-mono text-xs tabular-nums text-ink-3">
                      {timeFormat.format(new Date(entry.timestamp))}
                    </time>
                    <span className={clsx("text-sm font-medium", prominent ? "text-ink" : "text-ink-2")}>
                      {entry.kind === "note" ? labelFor(entry.title.replace(/ /g, "_")) : entry.title}
                    </span>
                    <span className="rounded bg-surface-3 px-1.5 text-[10px] tracking-wide text-ink-3 uppercase">
                      {entry.source.includes(".") || entry.source.includes(" ") ? entry.source : labelFor(entry.source)}
                    </span>
                    {isAlert ? (
                      <Link
                        href={`/alerts?alert=${entry.ref_id}`}
                        className="font-mono text-xs text-accent hover:underline"
                      >
                        {alertRef(entry.ref_id)}
                      </Link>
                    ) : null}
                    {entry.ref_type === "investigation" ? (
                      <Link
                        href={`/investigations/${entry.ref_id}`}
                        className="font-mono text-xs text-accent hover:underline"
                      >
                        {investigationRef(entry.ref_id)}
                      </Link>
                    ) : null}
                  </div>
                  {entry.detail ? (
                    <p className="mt-0.5 text-sm leading-relaxed text-ink-2">{entry.detail}</p>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </section>
      ))}
    </div>
  );
}

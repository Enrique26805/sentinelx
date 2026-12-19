import clsx from "clsx";
import Link from "next/link";
import { alertQueryToSearch } from "@/lib/api/query-string";
import { SEVERITIES, type AlertQuery, type Severity } from "@/lib/api/types";
import { SEVERITY_DOT } from "@/components/ui/SeverityBadge";

/** One card per severity with the number of open alerts. Clicking filters the queue. */
export function SeveritySummary({
  counts,
  query,
}: {
  counts: Record<Severity, number>;
  query: AlertQuery;
}) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {SEVERITIES.map((severity) => {
        const active = query.severity?.length === 1 && query.severity[0] === severity;
        const href = `/alerts${alertQueryToSearch({
          ...query,
          severity: active ? [] : [severity],
          status: active ? query.status : ["new", "triaged"],
        })}`;
        return (
          <Link
            key={severity}
            href={href}
            scroll={false}
            aria-current={active ? "true" : undefined}
            className={clsx(
              "group rounded-lg border bg-surface px-4 py-3 transition-colors",
              active ? "border-accent/60" : "border-line hover:border-line-strong",
            )}
          >
            <div className="flex items-center gap-2 text-xs uppercase tracking-wide text-ink-3">
              <span className={clsx("size-2 rounded-full", SEVERITY_DOT[severity])} aria-hidden />
              {severity}
            </div>
            <div className="mt-1 text-2xl font-semibold tabular-nums">{counts[severity]}</div>
            <div className="text-[11px] text-ink-3">open alerts</div>
          </Link>
        );
      })}
    </div>
  );
}

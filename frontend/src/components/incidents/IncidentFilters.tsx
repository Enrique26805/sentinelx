import clsx from "clsx";
import Link from "next/link";
import { incidentQueryToSearch } from "@/lib/api/query-string";
import { INCIDENT_STATUSES, SEVERITIES, type IncidentQuery } from "@/lib/api/types";
import { labelFor } from "@/lib/format";

function toggle<T>(list: T[] | undefined, value: T): T[] {
  const current = list ?? [];
  return current.includes(value) ? current.filter((v) => v !== value) : [...current, value];
}

const chip = (active: boolean) =>
  clsx(
    "rounded-md border px-2.5 py-1 text-xs capitalize transition-colors",
    active
      ? "border-accent/60 bg-accent/10 text-accent"
      : "border-line text-ink-2 hover:border-line-strong hover:text-ink",
  );

/**
 * Filter chips for the incident list. Each chip is a plain link to the URL
 * with that filter toggled, so this needs no browser JavaScript at all.
 */
export function IncidentFilters({ query }: { query: IncidentQuery }) {
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Status">
        {INCIDENT_STATUSES.map((s) => {
          const active = Boolean(query.status?.includes(s));
          return (
            <Link
              key={s}
              href={`/incidents${incidentQueryToSearch({ ...query, status: toggle(query.status, s) })}`}
              aria-current={active ? "true" : undefined}
              className={chip(active)}
              scroll={false}
            >
              {labelFor(s)}
            </Link>
          );
        })}
      </div>
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Severity">
        {SEVERITIES.map((s) => {
          const active = Boolean(query.severity?.includes(s));
          return (
            <Link
              key={s}
              href={`/incidents${incidentQueryToSearch({ ...query, severity: toggle(query.severity, s) })}`}
              aria-current={active ? "true" : undefined}
              className={chip(active)}
              scroll={false}
            >
              {s}
            </Link>
          );
        })}
      </div>
    </div>
  );
}

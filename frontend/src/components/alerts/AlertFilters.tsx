"use client";

import clsx from "clsx";
import { Loader2, Search, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, useTransition } from "react";
import { alertQueryToSearch } from "@/lib/api/query-string";
import {
  ALERT_STATUSES,
  SEVERITIES,
  type AlertQuery,
  type AlertSort,
} from "@/lib/api/types";
import { labelFor } from "@/lib/format";

function toggle<T>(list: T[] | undefined, value: T): T[] {
  const current = list ?? [];
  return current.includes(value) ? current.filter((v) => v !== value) : [...current, value];
}

function Chip({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={clsx(
        "rounded-md border px-2.5 py-1 text-xs capitalize transition-colors",
        active
          ? "border-accent/60 bg-accent/10 text-accent"
          : "border-line text-ink-2 hover:border-line-strong hover:text-ink",
      )}
    >
      {children}
    </button>
  );
}

/**
 * Filter controls for the alert queue.
 *
 * The filters live in the URL, not in React state: the server reads them and
 * filters the data, and an analyst can bookmark or share a filtered view.
 * This component only rewrites the URL.
 */
export function AlertFilters({ query, sources }: { query: AlertQuery; sources: string[] }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [search, setSearch] = useState(query.search ?? "");

  const apply = (next: AlertQuery) => {
    startTransition(() => {
      router.replace(`/alerts${alertQueryToSearch(next)}`, { scroll: false });
    });
  };

  // Wait until the analyst stops typing for 300 ms before searching.
  useEffect(() => {
    if (search === (query.search ?? "")) return;
    const timer = setTimeout(() => apply({ ...query, search }), 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const hasFilters = Boolean(
    query.severity?.length || query.status?.length || query.source?.length || query.search,
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <label className="relative min-w-64 flex-1">
          <span className="sr-only">Search alerts</span>
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by alert, user, IP, host or ATT&CK id"
            className="h-9 w-full rounded-md border border-line bg-surface pr-3 pl-9 text-sm placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
          />
        </label>
        <label className="flex items-center gap-2 text-xs text-ink-3">
          Sort
          <select
            value={query.sort ?? "severity"}
            onChange={(e) => apply({ ...query, sort: e.target.value as AlertSort })}
            className="h-9 rounded-md border border-line bg-surface px-2 text-sm text-ink focus:border-accent/60 focus:outline-none"
          >
            <option value="severity">Severity, then newest</option>
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </select>
        </label>
        {pending ? <Loader2 className="size-4 animate-spin text-ink-3" aria-label="Updating" /> : null}
        {hasFilters ? (
          <button
            type="button"
            onClick={() => {
              setSearch("");
              apply({ sort: query.sort });
            }}
            className="inline-flex items-center gap-1 text-xs text-ink-3 hover:text-ink"
          >
            <X className="size-3.5" /> Clear filters
          </button>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <fieldset className="flex flex-wrap items-center gap-1.5">
          <legend className="sr-only">Severity</legend>
          {SEVERITIES.map((s) => (
            <Chip
              key={s}
              active={Boolean(query.severity?.includes(s))}
              onClick={() => apply({ ...query, severity: toggle(query.severity, s) })}
            >
              {s}
            </Chip>
          ))}
        </fieldset>
        <fieldset className="flex flex-wrap items-center gap-1.5">
          <legend className="sr-only">Status</legend>
          {ALERT_STATUSES.map((s) => (
            <Chip
              key={s}
              active={Boolean(query.status?.includes(s))}
              onClick={() => apply({ ...query, status: toggle(query.status, s) })}
            >
              {labelFor(s)}
            </Chip>
          ))}
        </fieldset>
        <fieldset className="flex flex-wrap items-center gap-1.5">
          <legend className="sr-only">Source</legend>
          {sources.map((s) => (
            <Chip
              key={s}
              active={Boolean(query.source?.includes(s))}
              onClick={() => apply({ ...query, source: toggle(query.source, s) })}
            >
              {labelFor(s)}
            </Chip>
          ))}
        </fieldset>
      </div>
    </div>
  );
}

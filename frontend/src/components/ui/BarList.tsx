import Link from "next/link";
import type { ReactNode } from "react";

export interface BarListItem {
  key: string;
  label: ReactNode;
  value: number;
  href?: string;
}

/** A ranked list with a thin bar per row, scaled to the largest value. */
export function BarList({ items, unit }: { items: BarListItem[]; unit?: string }) {
  if (!items.length) return <p className="text-sm text-ink-3">Nothing to show.</p>;
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="space-y-2.5">
      {items.map((item) => {
        const label = item.href ? (
          <Link href={item.href} className="hover:text-accent">
            {item.label}
          </Link>
        ) : (
          item.label
        );
        return (
          <li key={item.key}>
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <span className="min-w-0 truncate text-ink-2">{label}</span>
              <span className="shrink-0 text-xs text-ink-3 tabular-nums">
                {item.value}
                {unit ? ` ${unit}` : ""}
              </span>
            </div>
            <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-3">
              <div className="h-full rounded-full bg-accent/70" style={{ width: `${(item.value / max) * 100}%` }} />
            </div>
          </li>
        );
      })}
    </ul>
  );
}

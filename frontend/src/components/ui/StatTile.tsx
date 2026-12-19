import clsx from "clsx";
import Link from "next/link";

/** One headline number with a label, optionally linking to the screen behind it. */
export function StatTile({
  label,
  value,
  note,
  href,
  tone = "neutral",
}: {
  label: string;
  value: number;
  note?: string;
  href?: string;
  tone?: "neutral" | "critical";
}) {
  const body = (
    <>
      <div className="text-xs text-ink-3">{label}</div>
      <div className={clsx("mt-1 text-3xl font-semibold tabular-nums", tone === "critical" && value > 0 && "text-sev-critical")}>
        {value}
      </div>
      {note ? <div className="mt-0.5 text-[11px] text-ink-3">{note}</div> : null}
    </>
  );
  const className = "block rounded-lg border border-line bg-surface px-4 py-3";
  return href ? (
    <Link href={href} className={clsx(className, "transition-colors hover:border-line-strong")}>
      {body}
    </Link>
  ) : (
    <div className={className}>{body}</div>
  );
}

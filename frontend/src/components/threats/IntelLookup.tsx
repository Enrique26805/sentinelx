import clsx from "clsx";
import Link from "next/link";
import { INDICATOR_TYPES, intelExtras, type IndicatorType, type IntelResult } from "@/lib/api/threats";
import { labelFor } from "@/lib/format";

const LABEL_STYLES: Record<string, string> = {
  malicious: "bg-sev-critical/15 text-sev-critical ring-sev-critical/40",
  known_exploited: "bg-sev-critical/15 text-sev-critical ring-sev-critical/40",
  suspicious: "bg-sev-medium/15 text-sev-medium ring-sev-medium/40",
  benign: "bg-emerald-400/10 text-emerald-300 ring-emerald-400/30",
};

/**
 * The lookup form is a plain GET form: submitting it puts the indicator in
 * the URL (/threats?type=ip&value=...), the server looks it up and renders
 * the answer. No browser JavaScript is involved, and results are shareable.
 */
export function IntelLookupForm({ type, value }: { type: IndicatorType; value: string }) {
  return (
    <form method="get" action="/threats" className="flex flex-wrap items-end gap-3">
      <label className="space-y-1 text-xs text-ink-3">
        <span>Type</span>
        <select
          name="type"
          defaultValue={type}
          className="block h-9 rounded-md border border-line bg-surface-2 px-2 text-sm text-ink focus:border-accent/60 focus:outline-none"
        >
          {INDICATOR_TYPES.map((t) => (
            <option key={t} value={t}>
              {t === "sha256" ? "File hash (SHA-256)" : t.toUpperCase()}
            </option>
          ))}
        </select>
      </label>
      <label className="min-w-64 flex-1 space-y-1 text-xs text-ink-3">
        <span>Indicator</span>
        <input
          name="value"
          defaultValue={value}
          required
          maxLength={200}
          placeholder="203.0.113.150"
          className="block h-9 w-full rounded-md border border-line bg-surface-2 px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
        />
      </label>
      <button
        type="submit"
        className="h-9 rounded-md bg-accent-strong px-4 text-sm font-medium text-white hover:bg-accent-stronger"
      >
        Look up
      </button>
    </form>
  );
}

export function IntelResultCard({ result }: { result: IntelResult }) {
  const tags = result.tags ?? [];
  const extra = intelExtras(result);
  return (
    <div className="space-y-3 rounded-md border border-line bg-surface-2 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={clsx(
            "inline-flex rounded px-2 py-0.5 text-[11px] font-semibold tracking-wide uppercase ring-1 ring-inset",
            LABEL_STYLES[result.label] ?? "bg-surface-3 text-ink-2 ring-line-strong",
          )}
        >
          {labelFor(result.label)}
        </span>
        <span className="font-mono text-sm break-all text-ink">{result.value}</span>
        {result.confidence != null ? (
          <span className="text-xs text-ink-3">confidence {result.confidence}/100</span>
        ) : null}
      </div>
      {result.reason ? <p className="text-sm text-ink-2">{result.reason}</p> : null}
      {tags.length || Object.keys(extra).length ? (
        <div className="flex flex-wrap gap-1.5">
          {tags.map((t) => (
            <span key={t} className="rounded bg-surface-3 px-1.5 py-0.5 text-[11px] text-ink-2">
              {t}
            </span>
          ))}
          {Object.entries(extra).map(([k, v]) => (
            <span key={k} className="rounded border border-line px-1.5 py-0.5 text-[11px] text-ink-3">
              {labelFor(k)}: <span className="font-mono text-ink-2">{v}</span>
            </span>
          ))}
        </div>
      ) : null}
      <p className="text-xs text-ink-3">
        Source: {result.source}
        {result.simulated ? " · simulated data, not a real reputation check" : ""}
      </p>
      {result.type === "ip" ? (
        <Link
          href={`/investigations/new?ip=${encodeURIComponent(result.value)}&request=${encodeURIComponent(`Investigate activity involving ${result.value}`)}`}
          className="inline-block text-xs text-accent hover:underline"
        >
          Investigate this IP
        </Link>
      ) : null}
    </div>
  );
}

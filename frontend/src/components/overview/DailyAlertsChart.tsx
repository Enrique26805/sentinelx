import type { DayCount } from "@/lib/api/overview";
import { SEVERITIES } from "@/lib/api/types";

const dayLabel = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", weekday: "short", day: "2-digit" });

/**
 * Alerts per day as a single-series bar chart. Each bar shows its count and
 * severity breakdown on hover or keyboard focus; the busiest day is labelled
 * directly. A visually hidden table carries the same numbers for screen readers.
 */
export function DailyAlertsChart({ days }: { days: DayCount[] }) {
  if (!days.length) return <p className="text-sm text-ink-3">No alerts yet.</p>;
  const max = Math.max(1, ...days.map((d) => d.total));
  const busiest = days.reduce((a, b) => (b.total > a.total ? b : a));
  return (
    <figure>
      <div className="flex h-44 items-end gap-3 border-b border-line pb-px">
        {days.map((d) => {
          const pct = (d.total / max) * 100;
          return (
            <div
              key={d.day}
              className="group relative flex h-full flex-1 flex-col justify-end focus:outline-none"
              tabIndex={0}
              role="img"
              aria-label={`${dayLabel.format(new Date(`${d.day}T00:00:00Z`))}: ${d.total} alerts`}
            >
              {d === busiest && d.total > 0 ? (
                <span aria-hidden className="mb-1 text-center text-xs text-ink-2 tabular-nums">{d.total}</span>
              ) : null}
              <div
                className="min-h-px rounded-t bg-accent/70 transition-colors group-hover:bg-accent group-focus:bg-accent"
                style={{ height: `${pct}%` }}
              />
              {/* Tooltip, shown on hover or keyboard focus; the aria-label above says the same. */}
              <div aria-hidden className="pointer-events-none absolute bottom-full left-1/2 z-10 mb-2 hidden w-36 -translate-x-1/2 rounded-md border border-line-strong bg-surface-2 p-2 text-xs shadow-lg group-hover:block group-focus:block">
                <div className="font-medium text-ink">
                  {dayLabel.format(new Date(`${d.day}T00:00:00Z`))}: {d.total} alerts
                </div>
                {SEVERITIES.filter((s) => d.bySeverity[s]).map((s) => (
                  <div key={s} className="flex justify-between text-ink-2 capitalize">
                    <span>{s}</span>
                    <span className="tabular-nums">{d.bySeverity[s]}</span>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
      <div className="mt-1.5 flex gap-3" aria-hidden>
        {days.map((d) => (
          <div key={d.day} className="flex-1 text-center text-[11px] text-ink-3">
            {dayLabel.format(new Date(`${d.day}T00:00:00Z`))}
          </div>
        ))}
      </div>
      <table className="sr-only">
        <caption>Alerts per day (UTC)</caption>
        <thead>
          <tr>
            <th scope="col">Day</th>
            <th scope="col">Alerts</th>
            {SEVERITIES.map((s) => (
              <th key={s} scope="col">
                {s}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {days.map((d) => (
            <tr key={d.day}>
              <th scope="row">{d.day}</th>
              <td>{d.total}</td>
              {SEVERITIES.map((s) => (
                <td key={s}>{d.bySeverity[s]}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

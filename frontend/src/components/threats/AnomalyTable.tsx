import Link from "next/link";
import type { AnomalyReport, AnomalyWindow } from "@/lib/api/threats";
import { formatDateTime } from "@/lib/format";

const isIp = (v: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v);

/** Score bar with a tick at the threshold, so "how far above normal" is visible. */
function ScoreBar({ score, threshold }: { score: number; threshold: number }) {
  return (
    <div className="flex items-center gap-2" title={`Score ${score.toFixed(3)}, threshold ${threshold.toFixed(3)}`}>
      <div className="relative h-1.5 w-24 rounded-full bg-surface-3">
        <div className="h-full rounded-full bg-sev-high/80" style={{ width: `${Math.min(1, score) * 100}%` }} />
        <div className="absolute -top-1 h-3.5 w-px bg-ink-2" style={{ left: `${threshold * 100}%` }} aria-hidden />
      </div>
      <span className="font-mono text-xs text-ink-2 tabular-nums">{score.toFixed(3)}</span>
    </div>
  );
}

function Features({ window }: { window: AnomalyWindow }) {
  return (
    <ul className="space-y-0.5 text-xs text-ink-2">
      {window.top_features.slice(0, 3).map((f) => (
        <li key={f.feature}>
          {f.description}: <span className="font-mono text-ink">{f.value}</span>
          <span className="text-ink-3"> (normal {f.baseline_median})</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * The Isolation Forest's most unusual (entity, hour) windows. Each row says
 * which features made it unusual compared with the learned baseline.
 */
export function AnomalyTable({ report }: { report: AnomalyReport }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[900px] text-left text-sm">
        <thead className="border-b border-line text-[11px] tracking-wide text-ink-3 uppercase">
          <tr>
            <th scope="col" className="px-4 py-2.5 font-medium">Entity and hour</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Score</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Why it is unusual</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Seen with</th>
            <th scope="col" className="px-4 py-2.5 font-medium">Events</th>
            <th scope="col" className="px-4 py-2.5 font-medium" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {report.windows.map((w) => (
            <tr key={`${w.entity}-${w.window_start}`} className="align-top hover:bg-surface-2">
              <td className="px-4 py-3">
                <div className="font-mono text-sm text-ink">{w.entity}</div>
                <div className="text-xs text-ink-3">{formatDateTime(w.window_start)}</div>
              </td>
              <td className="px-4 py-3">
                <ScoreBar score={w.anomaly_score} threshold={report.threshold} />
              </td>
              <td className="max-w-sm px-4 py-3">
                <Features window={w} />
              </td>
              <td className="px-4 py-3">
                <div className="flex flex-wrap gap-1">
                  {[...w.users, ...w.hosts].map((v) => (
                    <span key={v} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                      {v}
                    </span>
                  ))}
                </div>
              </td>
              <td className="px-4 py-3 text-xs whitespace-nowrap text-ink-3">
                {Object.entries(w.event_counts)
                  .filter(([, n]) => n > 0)
                  .map(([source, n]) => `${n} ${source}`)
                  .join(" · ")}
              </td>
              <td className="px-4 py-3 text-right">
                <Link
                  href={`/investigations/new?${new URLSearchParams({
                    request: `Investigate unusual activity from ${w.entity} around ${formatDateTime(w.window_start)}`,
                    ...(isIp(w.entity) ? { ip: w.entity } : {}),
                    ...(w.users[0] ? { user: w.users[0] } : {}),
                  })}`}
                  className="text-xs whitespace-nowrap text-accent hover:underline"
                >
                  Investigate
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

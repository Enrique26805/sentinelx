import clsx from "clsx";
import { AlertTriangle, CheckCircle2, Info, ShieldX, Wrench, XCircle, type LucideIcon } from "lucide-react";
import type { Step } from "@/lib/api/types";

const KIND_ICONS: Record<Step["kind"], LucideIcon> = {
  status: Info,
  tool_call: Wrench,
  denied: ShieldX,
  error: AlertTriangle,
};

const KIND_COLOURS: Record<Step["kind"], string> = {
  status: "text-ink-3",
  tool_call: "text-accent",
  denied: "text-sev-high",
  error: "text-sev-critical",
};

function Arguments({ args }: { args: Step["arguments"] }) {
  const entries = Object.entries(args);
  if (!entries.length) return null;
  return (
    <span className="font-mono text-[11px] text-ink-3">
      (
      {entries.map(([k, v], i) => (
        <span key={k}>
          {i ? ", " : ""}
          {k}=<span className="text-ink-2">{typeof v === "string" ? v : JSON.stringify(v)}</span>
        </span>
      ))}
      )
    </span>
  );
}

/**
 * The investigation trace: every status message and every MCP tool call with
 * its server, arguments, outcome and duration. `denied` means the host's
 * allowlist blocked a tool, which is the permission boundary working.
 */
export function StepList({ steps, live }: { steps: Step[]; live?: boolean }) {
  if (!steps.length) {
    return <p className="text-sm text-ink-3">{live ? "Waiting for the first step…" : "No steps recorded."}</p>;
  }
  return (
    <ol className="space-y-1.5" aria-live={live ? "polite" : undefined}>
      {steps.map((step) => {
        const Icon = KIND_ICONS[step.kind] ?? Info;
        return (
          <li key={step.id} className="flex items-start gap-3 rounded-md px-2 py-1.5 hover:bg-surface-2">
            <span className="w-6 pt-0.5 text-right font-mono text-[11px] text-ink-3 tabular-nums">{step.seq}</span>
            <Icon className={clsx("mt-0.5 size-4 shrink-0", KIND_COLOURS[step.kind])} aria-label={step.kind} />
            <div className="min-w-0 flex-1">
              <div className={clsx("text-sm", step.kind === "status" ? "text-ink-2" : "text-ink")}>{step.message}</div>
              {step.tool ? (
                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs">
                  <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                    {step.server}.{step.tool}
                  </span>
                  <Arguments args={step.arguments} />
                </div>
              ) : null}
            </div>
            <div className="flex shrink-0 items-center gap-2 pt-0.5 text-xs text-ink-3">
              {step.duration_ms != null ? <span className="font-mono tabular-nums">{step.duration_ms} ms</span> : null}
              {step.success === true ? <CheckCircle2 className="size-3.5 text-emerald-400" aria-label="succeeded" /> : null}
              {step.success === false ? <XCircle className="size-3.5 text-sev-critical" aria-label="failed" /> : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

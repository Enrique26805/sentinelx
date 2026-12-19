import clsx from "clsx";
import { ShieldAlert } from "lucide-react";
import Link from "next/link";
import { StatusPill } from "@/components/ui/StatusPill";
import { investigationRef, type Approval } from "@/lib/api/types";
import { formatDateTime, labelFor } from "@/lib/format";
import { DecisionForm } from "./DecisionForm";

/** What each response action would mean, in plain words, for whoever decides. */
export const ACTION_HELP: Record<string, string> = {
  isolate_host: "Cut the computer off the network, except for the security team's tools.",
  disable_account: "Stop the account from signing in until someone re-enables it.",
  reset_password: "Force a new password, ending any session that uses the old one.",
  block_ip: "Refuse traffic to and from this address at the firewall.",
  block_domain: "Stop computers from reaching this domain.",
  quarantine_file: "Move the file where it can't run, keeping a copy for analysis.",
};

export function ApprovalCard({
  approval,
  canDecide,
  incidentId,
}: {
  approval: Approval;
  canDecide: boolean;
  /** The dashboard incident linked to this approval's case, if any. */
  incidentId?: number;
}) {
  const pending = approval.status === "pending";
  return (
    <article
      className={clsx(
        "space-y-3 rounded-lg border bg-surface p-4",
        pending ? "border-sev-high/40" : "border-line",
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlert className={clsx("size-4", pending ? "text-sev-high" : "text-ink-3")} aria-hidden />
        <h3 className="text-sm font-semibold">{labelFor(approval.action)}</h3>
        <span className="max-w-full truncate font-mono text-xs text-ink-2">{approval.target}</span>
        <StatusPill status={approval.status} />
        <span className="ml-auto font-mono text-[11px] text-ink-3" data-testid="approval-id">
          {approval.id}
        </span>
      </div>
      {ACTION_HELP[approval.action] ? (
        <p className="text-xs text-ink-3">{ACTION_HELP[approval.action]}</p>
      ) : null}
      <p className="text-sm text-ink-2">
        <span className="text-ink-3">Why: </span>
        {approval.justification}
      </p>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-3">
        <span>
          Requested by {approval.requested_by} · {formatDateTime(approval.requested_at)}
        </span>
        {approval.investigation_id ? (
          <Link href={`/investigations/${approval.investigation_id}`} className="font-mono text-accent hover:underline">
            {investigationRef(approval.investigation_id)}
          </Link>
        ) : null}
        {incidentId ? (
          <Link href={`/incidents/${incidentId}`} className="font-mono text-accent hover:underline">
            Case {approval.incident_id}
          </Link>
        ) : (
          <span className="font-mono">Case {approval.incident_id}</span>
        )}
      </div>
      {pending ? (
        <DecisionForm approvalId={approval.id} canDecide={canDecide} />
      ) : (
        <p className="rounded-md bg-surface-2 px-3 py-2 text-xs text-ink-2">
          {labelFor(approval.status)} by {approval.decided_by ?? "unknown"}
          {approval.decided_at ? ` · ${formatDateTime(approval.decided_at)}` : ""}
          {approval.decision_note ? <span className="block pt-1 text-ink-3">“{approval.decision_note}”</span> : null}
        </p>
      )}
    </article>
  );
}

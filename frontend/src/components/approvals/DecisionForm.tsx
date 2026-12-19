"use client";

import { Check, Loader2, X } from "lucide-react";
import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import { decideApproval, type DecisionState } from "@/app/actions";

/** Both buttons are disabled while the decision is being saved, so it can't be sent twice. */
function DecisionButtons() {
  const { pending } = useFormStatus();
  return (
    <>
      <button
        type="submit"
        name="decision"
        value="approved"
        disabled={pending}
        className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-700 px-3 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
      >
        <Check className="size-3.5" /> Approve
      </button>
      <button
        type="submit"
        name="decision"
        value="rejected"
        disabled={pending}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-sev-critical/50 px-3 text-xs font-medium text-sev-critical hover:bg-sev-critical/10 disabled:opacity-60"
      >
        <X className="size-3.5" /> Reject
      </button>
      {pending ? <Loader2 className="size-4 animate-spin text-ink-3" aria-label="Saving" /> : null}
    </>
  );
}

/**
 * Approve or reject one proposed action. A rejection needs a reason, so the
 * record explains itself later. The two buttons share one form; the one you
 * press sends its `decision` value.
 */
export function DecisionForm({ approvalId, canDecide }: { approvalId: string; canDecide: boolean }) {
  const [state, action] = useActionState<DecisionState, FormData>(decideApproval.bind(null, approvalId), {
    error: null,
    done: false,
  });

  if (!canDecide) {
    return (
      <p className="text-xs text-ink-3">
        Only an admin can decide. The dashboard is connected with a lower role.
      </p>
    );
  }

  return (
    <form action={action} className="space-y-2">
      <label htmlFor={`note-${approvalId}`} className="sr-only">
        Decision note
      </label>
      <textarea
        id={`note-${approvalId}`}
        name="note"
        rows={2}
        maxLength={2000}
        placeholder="Note for the record (required to reject)"
        className="w-full resize-y rounded-md border border-line bg-surface px-3 py-2 text-sm placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
      />
      <div className="flex flex-wrap items-center gap-2">
        <DecisionButtons />
        {state.error ? (
          <p role="alert" className="text-xs text-sev-critical">
            {state.error}
          </p>
        ) : null}
      </div>
    </form>
  );
}

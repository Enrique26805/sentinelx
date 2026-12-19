"use client";

import { useActionState, useEffect, useRef } from "react";
import { addIncidentNote, type NoteFormState } from "@/app/actions";
import { SubmitButton } from "@/components/ui/SubmitButton";

/** Add an analyst note. It appears in the timeline as soon as it is saved. */
export function NoteForm({ incidentId }: { incidentId: number }) {
  const [state, action] = useActionState<NoteFormState, FormData>(
    addIncidentNote.bind(null, incidentId),
    { error: null, ok: false },
  );
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (state.ok) formRef.current?.reset();
  }, [state]);

  return (
    <form ref={formRef} action={action} className="space-y-2">
      <label htmlFor="note" className="sr-only">
        Note
      </label>
      <textarea
        id="note"
        name="message"
        rows={3}
        maxLength={4000}
        required
        placeholder="What did you find or decide? Notes are part of the incident record."
        className="w-full resize-y rounded-md border border-line bg-surface-2 px-3 py-2 text-sm placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
      />
      <div className="flex items-center gap-3">
        <SubmitButton variant="primary">Add note</SubmitButton>
        {state.error ? (
          <p role="alert" className="text-xs text-sev-critical">
            {state.error}
          </p>
        ) : null}
      </div>
    </form>
  );
}

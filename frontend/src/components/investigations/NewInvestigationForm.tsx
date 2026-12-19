"use client";

import { useActionState } from "react";
import { startInvestigation, type StartInvestigationState } from "@/app/actions";
import { SubmitButton } from "@/components/ui/SubmitButton";

const input =
  "h-9 w-full rounded-md border border-line bg-surface-2 px-3 text-sm placeholder:text-ink-3 focus:border-accent/60 focus:outline-none";

export interface InvestigationDefaults {
  request?: string;
  targetIp?: string;
  targetUser?: string;
  incidentId?: number;
}

/** The form that starts an investigation. The Server Action checks every field. */
export function NewInvestigationForm({ defaults }: { defaults: InvestigationDefaults }) {
  const [state, action] = useActionState<StartInvestigationState, FormData>(startInvestigation, {
    error: null,
  });

  return (
    <form action={action} className="space-y-5">
      <div className="space-y-1.5">
        <label htmlFor="request" className="text-sm font-medium">
          What should SentinelX investigate?
        </label>
        <textarea
          id="request"
          name="request"
          rows={3}
          maxLength={2000}
          defaultValue={defaults.request}
          placeholder="Investigate the suspicious VPN logins from 203.0.113.45 against jsmith"
          className="w-full resize-y rounded-md border border-line bg-surface-2 px-3 py-2 text-sm placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
        />
        <p className="text-xs text-ink-3">
          The engine also picks out IPs, usernames, hosts, domains, hashes and CVEs from this text.
        </p>
      </div>
      <div className="grid gap-4 sm:grid-cols-3">
        <div className="space-y-1.5">
          <label htmlFor="target_ip" className="text-sm font-medium">
            Target IP
          </label>
          <input id="target_ip" name="target_ip" defaultValue={defaults.targetIp} placeholder="203.0.113.45" className={input} />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="target_user" className="text-sm font-medium">
            Target user
          </label>
          <input id="target_user" name="target_user" defaultValue={defaults.targetUser} placeholder="jsmith" className={input} />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="incident_id" className="text-sm font-medium">
            Incident number <span className="font-normal text-ink-3">(optional)</span>
          </label>
          <input
            id="incident_id"
            name="incident_id"
            inputMode="numeric"
            defaultValue={defaults.incidentId}
            placeholder="2001"
            className={input}
          />
        </div>
      </div>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">How to investigate</legend>
        <label className="flex items-start gap-3 rounded-md border border-line p-3 has-[:checked]:border-accent/60">
          <input type="radio" name="mode" value="engine" defaultChecked className="mt-1 accent-sky-400" />
          <span>
            <span className="text-sm font-medium">Investigation engine</span>
            <span className="block text-xs text-ink-3">
              Deterministic rules across all five MCP servers. No AI model; the same input always gives the same result.
            </span>
          </span>
        </label>
        <label className="flex items-start gap-3 rounded-md border border-line p-3 has-[:checked]:border-accent/60">
          <input type="radio" name="mode" value="agent" className="mt-1 accent-sky-400" />
          <span>
            <span className="text-sm font-medium">AI agent</span>
            <span className="block text-xs text-ink-3">
              The LangGraph agent chooses each tool and explains why, then writes a narrative that is checked
              against the evidence. Proposed actions wait for a person.
            </span>
          </span>
        </label>
      </fieldset>
      <fieldset className="space-y-1.5">
        <legend className="text-sm font-medium">
          Agent planner <span className="font-normal text-ink-3">(AI agent only)</span>
        </legend>
        <div className="flex flex-wrap gap-4 text-sm text-ink-2">
          <label className="flex items-center gap-1.5">
            <input type="radio" name="planner" value="heuristic" defaultChecked className="accent-sky-400" />
            Rule-based (needs nothing installed)
          </label>
          <label className="flex items-center gap-1.5">
            <input type="radio" name="planner" value="ollama" className="accent-sky-400" />
            Local language model (needs Ollama)
          </label>
        </div>
      </fieldset>
      <label className="flex items-center gap-2 text-sm text-ink-2">
        <input type="checkbox" name="open_case" className="accent-sky-400" />
        File a case in the incident response store if the verdict is suspicious or malicious
      </label>
      <div className="flex items-center gap-3">
        <SubmitButton variant="primary">Start investigation</SubmitButton>
        {state.error ? (
          <p role="alert" className="text-sm text-sev-critical">
            {state.error}
          </p>
        ) : null}
      </div>
    </form>
  );
}

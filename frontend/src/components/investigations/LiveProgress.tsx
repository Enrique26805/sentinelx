"use client";

import { Radio } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { isFinished, type Evidence, type InvestigationStatus, type Step } from "@/lib/api/types";
import { EvidenceList } from "./EvidenceList";
import { StepList } from "./StepList";

/** Add items that are not in the list yet (the stream can repeat after a reconnect). */
export function mergeById<T extends { id: number }>(list: T[], item: T): T[] {
  return list.some((x) => x.id === item.id) ? list : [...list, item];
}

/**
 * Steps and evidence, updated live while the investigation runs.
 *
 * The server renders the page with what exists so far. If the investigation
 * is still running, this component opens a Server-Sent Events connection to
 * /api/investigations/:id/events and appends each step and evidence item as it
 * arrives. When the stream says "end", it asks the server for a fresh page,
 * which brings in the final report.
 */
export function LiveProgress({
  investigationId,
  status: initialStatus,
  steps: initialSteps,
  evidence: initialEvidence,
}: {
  investigationId: number;
  status: InvestigationStatus;
  steps: Step[];
  evidence: Evidence[];
}) {
  const router = useRouter();
  const [steps, setSteps] = useState(initialSteps);
  const [evidence, setEvidence] = useState(initialEvidence);
  const [status, setStatus] = useState(initialStatus);
  const [connection, setConnection] = useState<"idle" | "live" | "lost">("idle");
  const live = !isFinished(status);

  useEffect(() => {
    if (isFinished(initialStatus)) return;
    const source = new EventSource(`/api/investigations/${investigationId}/events`);
    source.onopen = () => setConnection("live");
    source.onerror = () => setConnection(source.readyState === EventSource.CLOSED ? "lost" : "idle");
    source.addEventListener("step", (e) => setSteps((list) => mergeById(list, JSON.parse(e.data) as Step)));
    source.addEventListener("evidence", (e) =>
      setEvidence((list) => mergeById(list, JSON.parse(e.data) as Evidence)),
    );
    source.addEventListener("status", (e) => setStatus((JSON.parse(e.data) as { status: InvestigationStatus }).status));
    source.addEventListener("end", () => {
      source.close();
      setConnection("idle");
      router.refresh(); // fetch the finished investigation, with its report
    });
    return () => source.close();
  }, [investigationId, initialStatus, router]);

  const indicator = live ? (
    <span className="inline-flex items-center gap-1.5 text-xs text-accent">
      <Radio className="size-3.5 animate-pulse" aria-hidden />
      {connection === "lost" ? "Connection lost, reload to retry" : `Live · ${status}`}
    </span>
  ) : null;

  return (
    <div className="space-y-5">
      <Card title={`Investigation trace (${steps.length} steps)`} actions={indicator}>
        <StepList steps={steps} live={live} />
      </Card>
      <Card title={`Evidence (${evidence.length})`}>
        <EvidenceList evidence={evidence} live={live} />
      </Card>
    </div>
  );
}

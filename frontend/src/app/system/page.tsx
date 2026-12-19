import clsx from "clsx";
import { CheckCircle2, XCircle } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { getApi } from "@/lib/api";
import type { McpServerHealth, McpTool } from "@/lib/api/types";

export const metadata: Metadata = { title: "MCP servers" };

/** What each permission class lets a caller do. */
const PERMISSION_HELP: Record<string, string> = {
  read: "Reads data. Allowed for viewers, analysts and the AI agent.",
  case: "Writes case files. Only the investigation workflow may call these.",
  response: "Requests a response action. Always needs a person's approval.",
};

/**
 * The MCP layer at a glance: every server the backend connects to, whether
 * it is healthy, and every tool it offers with its permission class. This is
 * the "MCP server registry" idea from the project brief.
 */
export default function SystemPage() {
  return (
    <>
      <PageHeader title="MCP servers" subtitle="The security tools behind every investigation, and who may call what" />
      <main className="space-y-5 p-6">
        <Suspense fallback={<Skeleton className="h-96 w-full rounded-lg" />}>
          <Servers />
        </Suspense>
      </main>
    </>
  );
}

async function Servers() {
  const api = await getApi();
  const [servers, tools] = await Promise.all([api.listMcpServers(), api.listMcpTools()]);
  if (!servers) {
    return (
      <Card>
        <EmptyState title="The connected backend does not report MCP server health yet" />
      </Card>
    );
  }
  const healthy = servers.filter((s) => s.healthy).length;
  return (
    <>
      <p className="text-sm text-ink-2">
        {healthy} of {servers.length} servers healthy. If one is down, investigations continue without it and say
        which source was missing.
      </p>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {servers.map((s) => (
          <ServerCard key={s.server} server={s} tools={(tools ?? []).filter((t) => t.server === s.server)} />
        ))}
      </div>
    </>
  );
}

function ServerCard({ server: s, tools }: { server: McpServerHealth; tools: McpTool[] }) {
  return (
    <Card
      title={
        <span className="inline-flex items-center gap-2">
          {s.healthy ? (
            <CheckCircle2 className="size-4 text-emerald-400" aria-label="healthy" />
          ) : (
            <XCircle className="size-4 text-sev-critical" aria-label="unhealthy" />
          )}
          <span className="font-mono">{s.server}</span>
        </span>
      }
    >
      <div className="space-y-3">
        <p className="text-sm text-ink-2">{s.description}</p>
        {s.error ? <p className="font-mono text-xs text-sev-critical">{s.error}</p> : null}
        <dl className="grid grid-cols-4 gap-2 text-center">
          {[
            ["Tools", s.tools],
            ["Calls", s.calls],
            ["Failures", s.failures],
            ["Transport", s.transport],
          ].map(([label, value]) => (
            <div key={label} className="rounded-md bg-surface-2 px-2 py-1.5">
              <dt className="text-[10px] tracking-wide text-ink-3 uppercase">{label}</dt>
              <dd className={clsx("text-sm tabular-nums", label === "Failures" && Number(value) > 0 ? "text-sev-critical" : "text-ink")}>
                {value}
              </dd>
            </div>
          ))}
        </dl>
        {tools.length ? (
          <details>
            <summary className="cursor-pointer text-xs text-ink-3 hover:text-ink-2">Tools ({tools.length})</summary>
            <ul className="mt-2 space-y-1.5">
              {tools.map((t) => (
                <li key={t.name} className="text-xs">
                  <span className="font-mono text-ink">{t.name}</span>
                  {t.permission_class ? (
                    <span
                      title={PERMISSION_HELP[t.permission_class]}
                      className={clsx(
                        "ml-1.5 rounded px-1 py-0.5 text-[10px] uppercase",
                        t.permission_class === "read" && "bg-surface-3 text-ink-3",
                        t.permission_class === "case" && "bg-accent/10 text-accent",
                        t.permission_class === "response" && "bg-sev-high/10 text-sev-high",
                      )}
                    >
                      {t.permission_class}
                    </span>
                  ) : null}
                  <span className="block text-ink-3">{t.description}</span>
                </li>
              ))}
            </ul>
          </details>
        ) : null}
      </div>
    </Card>
  );
}

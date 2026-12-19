import clsx from "clsx";
import { getApi } from "@/lib/api";
import { ApiError } from "@/lib/api/http";

/**
 * Shows where the dashboard's data comes from: the built-in synthetic data,
 * or the live backend and whether it is healthy. Nobody should mistake demo
 * data for a real investigation.
 */
export async function DataSourceBadge() {
  const api = await getApi();
  if (api.kind === "mock") {
    return (
      <Badge tone="muted" label="Demo data">
        Built-in synthetic data
      </Badge>
    );
  }
  // Read the health first and build the JSX afterwards: errors thrown while
  // rendering belong to error boundaries, not try/catch.
  const [health, meOrError] = await Promise.all([
    api.health().catch(() => null),
    api.whoAmI().catch((error: unknown) => error),
  ]);
  const me = meOrError instanceof Error ? null : (meOrError as Awaited<ReturnType<typeof api.whoAmI>>);
  const keyRefused = meOrError instanceof ApiError && (meOrError.status === 401 || meOrError.status === 403);
  if (!health) {
    return (
      <Badge tone="bad" label="Backend unreachable">
        Check that the API is running
      </Badge>
    );
  }
  if (keyRefused) {
    return (
      <Badge tone="warn" label="API key needed">
        The backend refused the dashboard. Set SENTINELX_API_KEY to a valid key.
      </Badge>
    );
  }
  const identity = me ? (
    <div>
      Acting as {me.name} ({me.role}){me.authenticated ? "" : ", no API key"}
    </div>
  ) : null;
  return health.status === "ok" ? (
    <Badge tone="ok" label="Live backend">
      API {health.version} · database ok
      {identity}
    </Badge>
  ) : (
    <Badge tone="warn" label="Backend degraded">
      Database {health.database}
    </Badge>
  );
}

function Badge({
  tone,
  label,
  children,
}: {
  tone: "ok" | "warn" | "bad" | "muted";
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-2">
      <span
        className={clsx(
          "mt-1 size-2 shrink-0 rounded-full",
          tone === "ok" && "bg-emerald-400",
          tone === "warn" && "bg-sev-medium",
          tone === "bad" && "bg-sev-critical",
          tone === "muted" && "bg-ink-3",
        )}
        aria-hidden
      />
      <div>
        <div className="font-medium text-ink-2">{label}</div>
        <div>{children}</div>
      </div>
    </div>
  );
}

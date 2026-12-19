"use client";

import { useEffect } from "react";

/**
 * Shown when a page fails to load, for example because the backend is down.
 * The sidebar stays usable, and "Try again" re-renders the page.
 */
export default function PageError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <main className="p-6">
      <div role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/5 p-8">
        <h2 className="text-base font-semibold">This page could not load its data</h2>
        <p className="mt-1 max-w-xl text-sm text-ink-2">
          The SentinelX API may be stopped, unreachable, or refusing the dashboard&apos;s API key.
          Check that the backend is running, that SENTINELX_API_URL points to it, and, if the
          backend requires keys, that SENTINELX_API_KEY is set. Then try again.
        </p>
        {error.digest ? <p className="mt-2 font-mono text-xs text-ink-3">Error id: {error.digest}</p> : null}
        <button
          type="button"
          onClick={reset}
          className="mt-4 h-8 rounded-md border border-line-strong px-3 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink"
        >
          Try again
        </button>
      </div>
    </main>
  );
}

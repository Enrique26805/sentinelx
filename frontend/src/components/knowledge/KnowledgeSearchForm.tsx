/** A plain GET form: the question goes into the URL and the server searches. */
export function KnowledgeSearchForm({ query }: { query: string }) {
  return (
    <form method="get" action="/threats" className="flex flex-wrap items-end gap-3">
      <label className="min-w-72 flex-1 space-y-1 text-xs text-ink-3">
        <span>Ask the knowledge base</span>
        <input
          name="q"
          defaultValue={query}
          maxLength={300}
          placeholder="How should I respond to password spraying?"
          className="block h-9 w-full rounded-md border border-line bg-surface-2 px-3 text-sm text-ink placeholder:text-ink-3 focus:border-accent/60 focus:outline-none"
        />
      </label>
      <button type="submit" className="h-9 rounded-md bg-accent-strong px-4 text-sm font-medium text-white hover:bg-accent-stronger">
        Search
      </button>
    </form>
  );
}

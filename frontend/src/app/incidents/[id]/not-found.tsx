import Link from "next/link";

export default function IncidentNotFound() {
  return (
    <main className="p-6">
      <div className="rounded-lg border border-line bg-surface p-10 text-center">
        <h2 className="text-base font-semibold">Incident not found</h2>
        <p className="mt-1 text-sm text-ink-3">It may have been removed, or the link is wrong.</p>
        <Link href="/incidents" className="mt-4 inline-block text-sm text-accent hover:underline">
          Back to incidents
        </Link>
      </div>
    </main>
  );
}

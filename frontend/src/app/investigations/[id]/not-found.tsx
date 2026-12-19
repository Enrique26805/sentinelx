import Link from "next/link";

export default function InvestigationNotFound() {
  return (
    <main className="p-6">
      <div className="rounded-lg border border-line bg-surface p-10 text-center">
        <h2 className="text-base font-semibold">Investigation not found</h2>
        <p className="mt-1 text-sm text-ink-3">It may have been removed, or the link is wrong.</p>
        <Link href="/investigations" className="mt-4 inline-block text-sm text-accent hover:underline">
          Back to investigations
        </Link>
      </div>
    </main>
  );
}

import type { ReactNode } from "react";

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-16 text-center">
      <p className="text-sm font-medium text-ink-2">{title}</p>
      {children ? <p className="max-w-sm text-xs text-ink-3">{children}</p> : null}
    </div>
  );
}

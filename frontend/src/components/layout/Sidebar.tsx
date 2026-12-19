import { ShieldHalf } from "lucide-react";
import { Suspense } from "react";
import { DataSourceBadge } from "./DataSourceBadge";
import { NavLinks, NavList } from "./NavLinks";

export function Sidebar() {
  return (
    <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-line bg-surface md:flex">
      <div className="flex h-14 items-center gap-2.5 border-b border-line px-5">
        <span className="grid size-8 place-items-center rounded-md bg-accent/15 text-accent">
          <ShieldHalf className="size-5" aria-hidden />
        </span>
        <div className="leading-tight">
          <div className="text-sm font-semibold tracking-wide">SentinelX</div>
          <div className="text-[11px] text-ink-3">Agentic SOC</div>
        </div>
      </div>
      <Suspense fallback={<NavList pathname={null} />}>
        <NavLinks />
      </Suspense>
      <div className="space-y-3 border-t border-line px-5 py-4 text-[11px] leading-relaxed text-ink-3">
        <Suspense fallback={<div className="h-8" />}>
          <DataSourceBadge />
        </Suspense>
        <div>
          <div className="font-medium text-ink-2">Arclight Logistics</div>
          Fictional company, synthetic lab
        </div>
      </div>
    </aside>
  );
}

"use client";

import clsx from "clsx";
import { Bell, Bot, Briefcase, LayoutDashboard, Network, Radar, ScrollText, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";

/** Screens that exist so far. Later milestones add to this list. */
export const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard, ready: true },
  { href: "/alerts", label: "Alert queue", icon: Bell, ready: true },
  { href: "/incidents", label: "Incidents", icon: Briefcase, ready: true },
  { href: "/investigations", label: "Investigations", icon: Bot, ready: true },
  { href: "/approvals", label: "Approvals", icon: ShieldCheck, ready: true },
  { href: "/threats", label: "Anomalies & intel", icon: Radar, ready: true },
  { href: "/system", label: "MCP servers", icon: Network, ready: true },
  { href: "/audit", label: "Audit log", icon: ScrollText, ready: true },
] as const;

/** The highlighted link follows the current URL. */
export function NavLinks() {
  return <NavList pathname={usePathname()} />;
}

/**
 * The links themselves. While the URL is not known yet (during prerendering),
 * the sidebar renders them with nothing highlighted.
 */
export function NavList({ pathname }: { pathname: string | null }) {
  return (
    <nav aria-label="Main" className="flex-1 space-y-0.5 p-3">
      {NAV_ITEMS.map(({ href, label, icon: Icon, ready }) => {
        const active =
          pathname !== null && (pathname === href || (href !== "/" && pathname.startsWith(`${href}/`)));
        if (!ready) {
          return (
            <span
              key={href}
              className="flex cursor-not-allowed items-center gap-3 rounded-md px-3 py-2 text-sm text-ink-3"
              title="Coming in a later milestone"
            >
              <Icon className="size-4" aria-hidden />
              {label}
              <span className="ml-auto rounded bg-surface-3 px-1.5 text-[10px] uppercase tracking-wide">
                Soon
              </span>
            </span>
          );
        }
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            className={clsx(
              "flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
              active
                ? "bg-accent/10 font-medium text-accent"
                : "text-ink-2 hover:bg-surface-2 hover:text-ink",
            )}
          >
            <Icon className="size-4" aria-hidden />
            {label}
          </Link>
        );
      })}
    </nav>
  );
}

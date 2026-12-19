import clsx from "clsx";
import type { ReactNode } from "react";

export function Card({
  title,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={clsx("rounded-lg border border-line bg-surface", className)}>
      {title ? (
        <div className="flex items-center gap-3 border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">{title}</h2>
          {actions ? <div className="ml-auto">{actions}</div> : null}
        </div>
      ) : null}
      <div className={clsx(bodyClassName ?? "p-4")}>{children}</div>
    </section>
  );
}

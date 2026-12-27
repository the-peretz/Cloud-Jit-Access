import { cn } from "../../lib/cn";

/**
 * A loading placeholder. `aria-hidden` because a shimmering box is noise to a
 * screen reader — the loading state is announced by the live region on the
 * surface that owns the query, not by its placeholder geometry.
 */
export function Skeleton({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      aria-hidden="true"
      className={cn("animate-pulse rounded bg-border-subtle", className)}
      {...props}
    />
  );
}

import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/cn";

/**
 * Tones map onto the `--color-status-*` theme tokens declared in index.css.
 *
 * The tone NAMES here stay pending/active/ended/failed even though StatusChip
 * now uses the five-group prog/wait/live/end/fail vocabulary. Badge is the
 * generic tinted pill used for things that are not request statuses at all
 * (SCIM state, provider labels, POLICY/SYSTEM markers), so borrowing the
 * status-group names would imply a relationship that does not exist. The
 * underlying tokens are aliased in index.css.
 */
const badgeVariants = cva(
  "inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-bold",
  {
    variants: {
      tone: {
        neutral: "border-border-subtle bg-surface-raised text-ink-muted",
        pending: "border-status-wait-bd bg-status-pending-bg text-status-pending",
        active: "border-status-live-bd bg-status-active-bg text-status-active",
        ended: "border-status-end-bd bg-status-ended-bg text-status-ended",
        failed: "border-status-fail-bd bg-status-failed-bg text-status-failed",
      },
    },
    defaultVariants: { tone: "neutral" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, tone, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

export { badgeVariants };

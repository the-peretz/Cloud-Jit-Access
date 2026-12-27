import * as React from "react";
import { cn } from "../../lib/cn";

/**
 * A native `<select>`, deliberately.
 *
 * Every filter in this app is a short single-choice list, and the native
 * control is keyboard-accessible, screen-reader-correct and mobile-native for
 * free. `@radix-ui/react-select` stays in package.json for later phases that
 * may need richer option rendering; it buys nothing here.
 */
export const Select = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement>
>(({ className, children, ...props }, ref) => (
  <select
    ref={ref}
    className={cn(
      // Matches Input: 8px radius, 1.5px border, recessed input surface.
      "h-9 rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink focus:border-accent disabled:cursor-not-allowed disabled:opacity-50",
      className,
    )}
    {...props}
  >
    {children}
  </select>
));
Select.displayName = "Select";

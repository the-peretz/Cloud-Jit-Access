import * as React from "react";
import { cn } from "../../lib/cn";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        // Inputs sit at 8px radius with a heavier 1.5px border and their own
        // recessed surface — the brand guide calls for inputs to read as wells
        // cut into the panel, not as panels themselves.
        "h-9 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink placeholder:text-ink-muted focus:border-accent disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  ),
);
Input.displayName = "Input";

// web/src/features/sandbox/components/SandboxStatusChip.tsx
//
// The lease status as a chip. It reuses the request-status tone tokens and the
// shape-plus-label convention of `StatusChip` (colour alone never carries the
// meaning), but takes a lease status, so `RequestStatus` is not widened.
import { cn } from "../../../lib/cn";
import type { SandboxLeaseStatus } from "../types";

type Tone = "prog" | "live" | "end" | "fail";

const TONE_BY_STATUS: Record<SandboxLeaseStatus, Tone> = {
  requested: "prog",
  provisioning: "prog",
  activating: "prog",
  active: "live",
  frozen: "fail",
  ended: "end",
  failed: "fail",
};

const LABEL_BY_STATUS: Record<SandboxLeaseStatus, string> = {
  requested: "Requested",
  provisioning: "Getting ready",
  activating: "Getting ready",
  active: "Active",
  frozen: "Frozen",
  ended: "Ended",
  failed: "Failed",
};

const TONE_CLASS: Record<Tone, string> = {
  prog: "bg-status-prog-bg text-status-prog border-status-prog-bd",
  live: "bg-status-live-bg text-status-live border-status-live-bd",
  end: "bg-status-end-bg text-status-end border-status-end-bd",
  fail: "bg-status-fail-bg text-status-fail border-status-fail-bd",
};

const DOT_CLASS: Record<Tone, string> = {
  prog: "rounded-full border-[1.5px] border-dashed border-current animate-[spin_2.4s_linear_infinite]",
  live: "rounded-full bg-current shadow-glow-live",
  end: "rounded-[1.5px] bg-current",
  fail: "rounded-[1.5px] bg-current rotate-45",
};

export function SandboxStatusChip({
  status,
  className,
}: {
  status: SandboxLeaseStatus;
  className?: string;
}) {
  // A status the server adds ahead of the client reads as "at rest", never as live.
  const tone: Tone = TONE_BY_STATUS[status] ?? "end";
  return (
    <span
      role="status"
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-bold",
        TONE_CLASS[tone],
        className,
      )}
    >
      <span aria-hidden="true" className={cn("size-[7px] shrink-0", DOT_CLASS[tone])} />
      {LABEL_BY_STATUS[status] ?? status}
    </span>
  );
}

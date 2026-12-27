import { cn } from "../lib/cn";
import type { RequestStatus } from "../api/types";

type Tone = "prog" | "wait" | "live" | "end" | "fail";

/**
 * Every one of the ELEVEN shipped statuses maps to a tone.
 *
 * Typed `Record<RequestStatus, Tone>` on purpose: if a status is ever added to
 * the union, this map stops compiling until it is given a tone. The alternative
 * — a partial map with a default — renders a live grant in the wrong colour and
 * says nothing at build time.
 *
 * Grants reuse this same vocabulary (schemas.py GrantSummary.status is a
 * RequestStatus), so there is no grant-specific branch.
 *
 * FIVE tones, not four. The previous palette folded every in-flight status into
 * one "pending" bucket, which conflated two genuinely different situations:
 * `pending` is waiting on a HUMAN decision (someone must click Approve), while
 * initializing/processing/grant_pending/finalizing are the pipeline moving on
 * its own. An admin scanning the queue needs to tell "blocked on me" from
 * "working" at a glance. This split is the design project's own grouping.
 */
const TONE_BY_STATUS: Record<RequestStatus, Tone> = {
  // Waiting on a human decision.
  pending: "wait",
  // In flight — the pipeline is moving under its own power.
  initializing: "prog",
  processing: "prog",
  grant_pending: "prog",
  finalizing: "prog",
  // Access exists (approved is the decision; granted is the provisioned grant).
  approved: "live",
  granted: "live",
  // Terminated without fault.
  denied: "end",
  expired: "end",
  revoked: "end",
  // Fault.
  failed: "fail",
};

const TONE_CLASS: Record<Tone, string> = {
  prog: "bg-status-prog-bg text-status-prog border-status-prog-bd",
  wait: "bg-status-wait-bg text-status-wait border-status-wait-bd",
  live: "bg-status-live-bg text-status-live border-status-live-bd",
  end: "bg-status-end-bg text-status-end border-status-end-bd",
  fail: "bg-status-fail-bg text-status-fail border-status-fail-bd",
};

/**
 * The dot's SHAPE and MOTION, which carry the meaning alongside colour.
 *
 * This is an accessibility requirement, not decoration: roughly 1 in 12 men has
 * a colour-vision deficiency, and several of these tones (cyan/blue vs grey,
 * amber vs grey) are exactly the pairs that collapse. A spinning dashed ring,
 * a pulsing hollow ring, a solid glowing dot, a square and a diamond stay
 * distinguishable with no colour perception at all. The text label is always
 * present too — this is the third redundant channel, not the only one.
 *
 * Every animation degrades to a static shape under `prefers-reduced-motion`
 * (handled globally in index.css), and the shape alone still separates them.
 */
const DOT_CLASS: Record<Tone, string> = {
  // Dashed ring, spinning — work is happening.
  prog: "rounded-full border-[1.5px] border-dashed border-current animate-[spin_2.4s_linear_infinite]",
  // Hollow ring, pulsing — waiting for someone to act.
  wait: "rounded-full border-2 border-current animate-[pulseDot_1.8s_ease-in-out_infinite]",
  // Solid dot with a glow — access is live right now.
  live: "rounded-full bg-current shadow-glow-live",
  // Square — ended, at rest.
  end: "rounded-[1.5px] bg-current",
  // Diamond — failed, visually "wrong" at a glance.
  fail: "rounded-[1.5px] bg-current rotate-45",
};

/**
 * "grant_pending" → "Grant pending". The wire values are snake_case; showing
 * one raw leaks the schema into the UI, and capitalising without unescaping the
 * underscore ("Grant_pending") reads as a bug.
 */
function humanise(status: string): string {
  const spaced = status.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function StatusChip({
  status,
  className,
}: {
  status: RequestStatus;
  className?: string;
}) {
  // The runtime fallback covers a status the server adds ahead of the client:
  // "end" is the honest neutral reading — it never overstates access as live.
  const tone: Tone = TONE_BY_STATUS[status] ?? "end";
  return (
    <span
      role="status"
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-bold",
        `status-${tone}`,
        TONE_CLASS[tone],
        className,
      )}
    >
      <span aria-hidden="true" className={cn("size-[7px] shrink-0", DOT_CLASS[tone])} />
      {humanise(status)}
    </span>
  );
}

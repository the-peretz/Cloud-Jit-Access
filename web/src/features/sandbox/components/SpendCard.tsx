// web/src/features/sandbox/components/SpendCard.tsx
//
// Spend against the freeze amount, as a meter. AWS reports spend late, so the
// card says how old the reading is. The two thresholds are marked on the bar.
import { formatUsd } from "../../../lib/money";
import { formatRelative } from "../../../lib/time";
import type { SandboxTerms } from "../types";

const CARD = "rounded-2xl border border-border-subtle bg-surface p-6";

/** 0-100, and 0 (not NaN or Infinity) when there is nothing to divide by. */
function percent(value: number, total: number): number {
  if (!(total > 0) || !Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, (value / total) * 100));
}

export function SpendCard({
  spendUsd,
  spendAt,
  terms,
}: {
  spendUsd: number | null;
  spendAt: string | null;
  terms: Pick<SandboxTerms, "notice_usd" | "freeze_usd">;
}) {
  const spend = spendUsd ?? 0;
  const fillPercent = percent(spend, terms.freeze_usd);
  const noticePercent = percent(terms.notice_usd, terms.freeze_usd);
  const fillTone =
    terms.freeze_usd > 0 && spend >= terms.freeze_usd
      ? "bg-status-fail"
      : spend >= terms.notice_usd && terms.notice_usd > 0
        ? "bg-status-wait"
        : "bg-status-live";

  return (
    <section className={CARD} aria-labelledby="sandbox-spend-heading">
      <h2 id="sandbox-spend-heading" className="text-[15px] font-bold text-ink">
        Spend
      </h2>
      <p className="mt-3 flex items-baseline gap-2">
        <span className="font-eyebrow text-2xl font-bold text-ink">{formatUsd(spendUsd)}</span>
        <span className="text-sm text-ink-muted">of {formatUsd(terms.freeze_usd)}</span>
      </p>

      <div
        role="meter"
        aria-label="Spend so far"
        aria-valuemin={0}
        aria-valuemax={terms.freeze_usd}
        aria-valuenow={Math.min(spend, terms.freeze_usd)}
        aria-valuetext={`${formatUsd(spend)} of ${formatUsd(terms.freeze_usd)}`}
        className="relative mt-3 h-2.5 overflow-hidden rounded-full bg-surface-raised"
      >
        <div
          data-fill
          className={`h-full rounded-full ${fillTone}`}
          style={{ width: `${fillPercent}%` }}
        />
        <span
          data-marker="notice"
          aria-hidden="true"
          className="absolute top-0 h-full w-0.5 bg-ink-muted"
          style={{ left: `${noticePercent}%` }}
        />
        <span
          data-marker="freeze"
          aria-hidden="true"
          className="absolute top-0 right-0 h-full w-0.5 bg-status-fail"
        />
      </div>

      <div className="mt-2 flex justify-between text-xs text-ink-muted">
        <span>Notice at {formatUsd(terms.notice_usd)}</span>
        <span>Freezes at {formatUsd(terms.freeze_usd)}</span>
      </div>

      <p className="mt-4 text-xs text-ink-muted">
        {spendAt === null
          ? "No spend reported yet."
          : `Updated ${formatRelative(spendAt)}. AWS reports spend with a delay.`}
      </p>
    </section>
  );
}

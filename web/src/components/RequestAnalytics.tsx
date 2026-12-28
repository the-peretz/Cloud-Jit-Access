import type { AuditEvent, RequestRecord } from "../api/types";
import { approvalSummary, requestSummary, summaryCsv } from "../lib/requestAnalytics";
import { Button } from "./ui/button";

type Props = { partial: boolean } & (
  | { requests: RequestRecord[] }
  | { events: AuditEvent[] }
);

function downloadCsv(csv: string, filename: string) {
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Metric({ label, value }: { label: string; value: number | string }) {
  return (
    <div>
      <dt className="text-xs text-ink-muted">{label}</dt>
      <dd className="font-semibold tabular-nums text-ink">{value}</dd>
    </div>
  );
}

export function RequestAnalytics(props: Props) {
  const summary = "requests" in props ? requestSummary(props.requests) : approvalSummary(props.events);
  const title = "requests" in summary ? "Access summary" : "Approval latency";
  return (
    <section aria-label={title} className="mb-4 space-y-2 rounded-xl border border-border-subtle bg-surface p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold text-ink">{title}</h2>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => downloadCsv(summaryCsv(summary, props.partial), "requests" in summary ? "requests.csv" : "approvals.csv")}
        >
          Download aggregate CSV
        </Button>
      </div>
      <p className="text-ink-muted" aria-live="polite">
        {props.partial ? "Partial results. Only loaded pages count toward this summary." : "All pages loaded."}
        {" "}Current filters apply.
      </p>
      {"requests" in summary ? (
        <>
          <dl className="flex flex-wrap gap-x-8 gap-y-2">
            <Metric label="Unique requests" value={summary.requests} />
            <Metric label="Granted hours" value={summary.grantedHours.toLocaleString(undefined, { maximumFractionDigits: 2 })} />
            <Metric label="Grants missing duration" value={summary.missingDuration} />
            {summary.providers.map(([provider, count]) => (
              <Metric key={provider} label={provider + " requests"} value={count} />
            ))}
          </dl>
          <p className="text-xs text-ink-muted">
            Granted hours measure scheduled access from grant to expiry, using approved hours when expiry is absent.
            Actual cloud usage and early revocation are outside this measure.
          </p>
        </>
      ) : (
        <>
          <dl className="flex flex-wrap gap-x-8 gap-y-2">
            <Metric label="Median time to approval" value={summary.medianSeconds === null ? "Unavailable" : summary.medianSeconds.toLocaleString() + " s"} />
            <Metric label="Valid pairs" value={summary.samples} />
            <Metric label="Requests without a valid pair" value={summary.unmatched} />
          </dl>
          <p className="text-xs text-ink-muted">
            Each request counts once, from creation to the first subsequent manual or automatic approval.
            Filters and date boundaries can exclude either event.
          </p>
        </>
      )}
    </section>
  );
}

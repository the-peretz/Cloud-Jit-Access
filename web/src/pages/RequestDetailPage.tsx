import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { PageHeader } from "../components/layout/PageHeader";
import { AuditTimeline } from "../components/AuditTimeline";
import { StatusChip } from "../components/StatusChip";
import { ProviderIcon } from "../components/ProviderIcon";
import { TargetCell } from "../components/TargetCell";
import { targetKindLabel } from "../lib/githubDisplay";
import { ErrorState } from "../components/ErrorState";
import { Skeleton } from "../components/ui/skeleton";
import { useApi } from "../api/ApiProvider";
import { ApiError } from "../api/ApiError";
import { formatDateTime, formatRelative } from "../lib/time";
import { NON_TERMINAL_STATUSES, type Provider, type RequestDetail } from "../api/types";

const DASH = "—";

/**
 * A terminal "this id does not resolve for you" failure. Keyed on the transport
 * status rather than the `not_found` code so a 404 that arrives without the
 * documented envelope (a gateway, a proxy) is still treated as terminal.
 */
function isNotFound(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/**
 * READ-ONLY detail view for a single access request.
 *
 * Task 10 puts the admin Approve/Deny/Revoke controls on the list pages
 * (RequestsPage, ExplorerPage), not here — this page stays a read surface.
 * That is a page-scoping choice, not a guarded invariant: no test in this
 * repo forbids a control here.
 *
 * Three states are handled distinctly. This is a single-record fetch, not a
 * paginated list, so Task 7's three-way list split (error-instead /
 * error-alongside / empty-but-more-pages) does not apply: there are no partial
 * results to preserve, so any failure replaces the body outright.
 */
export function RequestDetailPage() {
  const { id } = useParams<{ id: string }>();
  const api = useApi();
  const requestId = id ?? "";

  const query = useQuery<RequestDetail>({
    queryKey: ["request", requestId],
    queryFn: () => api.getRequest(requestId),
    enabled: Boolean(requestId),
    // Feature 3: a deep-linked row can be `grant_pending` for ~40-60s while
    // Identity Center provisions. Same non-terminal set as RequestsPage
    // (queries.ts / types.ts) so both surfaces agree on what "still moving"
    // means. No data yet (initial load, or a 404) means nothing to poll for.
    // Not stale-time-gated: TanStack's refetchInterval fires on its own
    // schedule regardless of staleTime.
    //
    // `refetchIntervalInBackground` is deliberately left at its default
    // (`false`) so a hidden tab does not keep polling.
    refetchInterval: (q) => {
      const status = q.state.data?.request.status;
      return status && NON_TERMINAL_STATUSES.has(status) ? 10_000 : false;
    },
  });

  const record = query.data?.request;

  // Exactly one <h1> on EVERY branch. It carries the request id only once the
  // record actually loaded — titling the page "r-9999" after a 404 would assert
  // a request that does not exist.
  const title = record ? record.request_id : "Request";

  return (
    <>
      <p className="mb-3.5">
        <Link to="/requests" className="text-sm text-accent underline">
          Back to requests
        </Link>
      </p>

      <PageHeader
        eyebrow="Request detail"
        title={title}
        description={record ? "Read-only view. Approve, deny, or revoke from the Requests/Explorer lists." : undefined}
        actions={record ? <StatusChip status={record.status} /> : undefined}
      />

      {query.isPending ? (
        <div className="space-y-3" aria-busy="true">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-11 rounded-[10px] bg-surface-raised animate-shimmer" />
          ))}
        </div>
      ) : query.isError ? (
        // The API writes operator-appropriate copy — including the deliberately
        // indistinguishable 404 for "no such request" and "not yours", which
        // would otherwise be an id-enumeration oracle. ErrorState renders that
        // envelope message verbatim rather than substituting our own.
        //
        // Not-found is still handled DISTINCTLY, just behaviourally rather than
        // in copy: a 404 is terminal, so refetching the same id can only return
        // the same 404, and Try again would be a control that cannot succeed.
        // Withholding it says "this is final" without leaking whether the id
        // exists. ErrorState renders no button when onRetry is absent.
        <ErrorState
          error={query.error}
          onRetry={isNotFound(query.error) ? undefined : () => void query.refetch()}
        />
      ) : record ? (
        <div className="grid grid-cols-[1.4fr_1fr] items-start gap-4">
          <dl className="grid grid-cols-3 gap-x-6 gap-y-4 rounded-xl border border-border-subtle bg-surface p-5 text-[13px]">
            <Field label="Requester" value={record.requester} />
            <Field
              label="Provider"
              value={
                <span className="inline-flex items-center gap-2">
                  <ProviderIcon provider={record.provider as Provider} />
                  {record.provider}
                </span>
              }
            />
            {/* account_name is NULLABLE — never render a bare `null`.
                Task 23: the LABEL is derived from `target_kind`, so a github
                row reads "Repository" rather than silently calling a
                repository an account (design section 2). */}
            <Field
              label={targetKindLabel(record)}
              value={<TargetCell row={record} fallbackName={record.account_name ?? DASH} />}
            />
            <Field label="Role" value={record.role} />
            <Field label="Source" value={record.source} />
            <Field label="Approver" value={record.approver ?? DASH} />
            <Timestamp label="Created" iso={record.created_at} />
            {/* The wire field is `resolved_at`, not `decided_at`. */}
            <Timestamp label="Resolved" iso={record.resolved_at} />
            <Timestamp label="Granted" iso={record.granted_at} />
            {/* A null passes straight through formatDateTime, which returns an
                em dash — never `new Date(null)` and its "Invalid Date". */}
            <Timestamp label="Expires" iso={record.expires_at} />

            {/* Task 12: plain hour figures through the local Field helper --
                NOT Timestamp/formatDateTime, which is for ISO instants and
                would render an hour count as "Invalid Date". Rendered only
                when the server actually sent a value: both fields are
                optional and absent on every pre-Task-1 row. */}
            {record.requested_duration_hours != null && (
              <Field label="Requested duration" value={`${record.requested_duration_hours}h`} />
            )}
            {record.approved_duration_hours != null && (
              <Field label="Approved duration" value={`${record.approved_duration_hours}h`} />
            )}

            <div className="col-span-3">
              <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted">
                Justification
              </dt>
              <dd className="mt-1.5 break-words text-ink">{record.justification}</dd>
            </div>

            {/* Only when the server actually recorded one. */}
            {record.denial_reason && (
              <div className="col-span-3 rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2.5">
                <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-status-fail">
                  {record.status === "failed" ? "Why it failed" : "Denial reason"}
                </dt>
                <dd className="mt-1.5 break-words text-ink">{record.denial_reason}</dd>
              </div>
            )}
          </dl>

          <section className="rounded-xl border border-border-subtle bg-surface p-5">
            <h2 className="mb-4 font-eyebrow text-[11px] font-bold tracking-[0.1em] uppercase text-ink-muted">
              Audit timeline
            </h2>
            {/* The shipped detail response names this `audit_timeline`. */}
            <AuditTimeline events={query.data.audit_timeline} />
          </section>
        </div>
      ) : null}
    </>
  );
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div>
      <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted">
        {label}
      </dt>
      <dd className="mt-1.5 break-words text-ink">{value}</dd>
    </div>
  );
}

/** Every timestamp goes through lib/time — a raw ISO string never reaches the DOM. */
function Timestamp({ label, iso }: { label: string; iso: string | null }) {
  return (
    <div>
      <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted">
        {label}
      </dt>
      <dd className="mt-1.5 text-ink" title={iso ? formatRelative(iso) : undefined}>
        {formatDateTime(iso)}
      </dd>
    </div>
  );
}

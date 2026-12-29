import { useMemo } from "react";
import { PageHeader } from "../components/layout/PageHeader";
import { StatusChip } from "../components/StatusChip";
import { ProviderIcon } from "../components/ProviderIcon";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { LoadMoreButton } from "../components/LoadMoreButton";
import { RequestAgainButton } from "../components/RequestAgainButton";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { flattenPages, useGrantsQuery, useRequestsQuery } from "../api/queries";
import { retryList } from "../api/retryList";
import { useMe } from "../api/ApiProvider";
import type { Grant, Provider, RequestRecord, RequestStatus } from "../api/types";
import { formatDateTime, formatRelative, lastNDays } from "../lib/time";
import { sameEmail } from "../lib/email";

const DASH = "—";

/**
 * The statuses that mean a request is OVER.
 *
 * The shipped vocabulary has ELEVEN members and only these four are terminal.
 * `initializing`, `processing`, `grant_pending` and `finalizing` are MID-
 * WORKFLOW — listing one here would show a user their in-progress request as
 * finished, a factual lie about their access. `pending` is awaiting a decision,
 * and `approved`/`granted` mean access exists right now, so none of those
 * belong either.
 */
/** 30-day maximum grant (src/core/workflows.py) plus 15 days of recency. */
export const RECENTLY_ENDED_WINDOW_DAYS = 45;
const RECENTLY_ENDED_PAGE_LIMIT = 100;
const ENDED_STATUSES = new Set<RequestStatus>(["denied", "expired", "revoked", "failed"]);

/**
 * The signed-in user's Home page: what access they hold, and what recently
 * ended, with a "Request again" affordance on ended rows.
 *
 * No admin controls here — Task 10 puts Approve/Deny/Revoke on the
 * RequestsPage/ExplorerPage lists, which are the estate-wide admin views;
 * Home is scoped to "my own access" for every signed-in user, admin or not.
 */
export function HomePage() {
  const me = useMe();
  const email = me.data?.email;

  // Active access comes from /v1/grants?active=true. The client-side email
  // filter is not redundant with the API's scoping: a NON-admin is already
  // scoped to themselves server-side, but an ADMIN or a console `requests`
  // viewer receives everyone's grants, so without this their Home page would
  // list the whole company.
  //
  // The filter is deliberately NOT sent as `requester=`: that param is honored
  // only for those two and silently discarded otherwise (client.ts), so it would
  // look like scoping while doing nothing — and it would change the query key,
  // and with it the filter set a next_token is bound to (§7b).
  const grantFilters = useMemo(() => ({ active: true }), []);
  const grants = useGrantsQuery(grantFilters);

  // "Recently ended" CANNOT use /v1/grants?active=false — that is a 422
  // `unsupported_filter`, and the router's own message prescribes
  // "use GET /v1/requests with a status filter" (reconciliation §5.2).
  //
  // `status` is a single Literal, not a list, so the four ended statuses cannot
  // be asked for in one call. This issues ONE unfiltered query and filters
  // client-side rather than four per-status queries: the ended section then has
  // exactly one pagination stream, one error state and one Load more, which is
  // what lets it reuse the Requests page's three-way empty and error splits.
  // The cost is real and is why those splits matter here — in-flight and active
  // rows arrive and are discarded, so ended rows can sit several pages deep and
  // early pages legitimately render nothing.
  //
  // The query is bounded to requests CREATED in the last RECENTLY_ENDED_WINDOW_DAYS
  // UTC days (the API's from_date/to_date are UTC day strings, inclusive), which
  // caps the worst-case walk. 45 = the 30-day maximum grant plus 15 days of
  // recency; a permanent role revoked later than that is still in Requests.
  // `limit` is the router's MAX_LIMIT: the fan-out returns limit/10 rows per
  // status per page, so 100 cuts the Load more clicks about 3x versus the
  // default 25. Neither is part of the cursor fingerprint's moving parts: the
  // window is computed once per mount so a next_token never meets a new filter.
  const requestFilters = useMemo(
    () => ({ ...lastNDays(RECENTLY_ENDED_WINDOW_DAYS), limit: RECENTLY_ENDED_PAGE_LIMIT }),
    [],
  );
  const requests = useRequestsQuery(requestFilters);

  const activeRows = flattenPages<Grant>(grants.data).filter((grant) =>
    sameEmail(grant.requester, email),
  );
  const endedRows = flattenPages<RequestRecord>(requests.data).filter(
    (record) => sameEmail(record.requester, email) && ENDED_STATUSES.has(record.status),
  );

  // Identity is a SEPARATE query, and BOTH of its unhappy paths would otherwise
  // produce a false "you have no access":
  //
  //  - PENDING: filtering on an undefined email yields zero rows, so treating
  //    that as "empty" flashes terminal copy before /v1/me resolves.
  //  - ERROR: `isPending` is FALSE once a query errors, so an errored /v1/me
  //    leaves email undefined, every row filtered out, and a perfectly healthy
  //    grants page (next_token: null) rendering "You have no active access" —
  //    a definitive lie about the user's access, arriving through the error
  //    door rather than the pending door.
  //
  // The error case folds into each section's existing error input: because the
  // client filter guarantees zero rows without an email, `showErrorInstead` is
  // true and the section is replaced by an ErrorState. No extra branch needed.
  const identityPending = me.isPending;
  const identityError = me.isError;

  // If identity failed, retry /v1/me as well so the lists can load.
  const retry = (retryOperation: () => void) => () => {
    if (identityError) void me.refetch();
    retryOperation();
  };

  return (
    <div>
      <PageHeader
        eyebrow="Home"
        title="Your access"
        description={me.data ? `Signed in as ${me.data.email}.` : undefined}
      />

      <Section
        id="active"
        title="My active access"
        caption="My active access"
        isPending={grants.isPending || identityPending}
        isError={grants.isError || identityError}
        error={grants.error ?? me.error}
        hasMore={Boolean(grants.hasNextPage)}
        isFetchingMore={grants.isFetchingNextPage}
        onRetry={retry(retryList(grants))}
        onLoadMore={() => void grants.fetchNextPage()}
        rowCount={activeRows.length}
        countLabel={`${activeRows.length} LIVE`}
        emptyTitle="You have no active access"
        emptyDescription="Access you are granted will appear here until it expires."
        headers={["Provider", "Account", "Role", "Granted", "Expires"]}
      >
        {activeRows.map((grant) => (
          <TableRow key={grant.request_id}>
            <ProviderCell provider={grant.provider} />
            <AccountCell accountName={grant.account_name} accountId={grant.account_id} />
            <TableCell>{grant.role}</TableCell>
            <TimeCell iso={grant.granted_at} />
            <TimeCell iso={grant.expires_at} />
          </TableRow>
        ))}
      </Section>

      <Section
        id="ended"
        title="Recently ended"
        caption="Recently ended"
        isPending={requests.isPending || identityPending}
        isError={requests.isError || identityError}
        error={requests.error ?? me.error}
        hasMore={Boolean(requests.hasNextPage)}
        isFetchingMore={requests.isFetchingNextPage}
        onRetry={retry(retryList(requests))}
        onLoadMore={() => void requests.fetchNextPage()}
        rowCount={endedRows.length}
        emptyTitle="Nothing has ended in the last 45 days"
        emptyDescription="Requests from the last 45 days that expired, were revoked, failed or were denied appear here."
        headers={["Status", "Provider", "Account", "Role", "Ended", ""]}
      >
        {endedRows.map((record) => (
          <TableRow key={record.request_id}>
            <TableCell>
              {/* The Status column is a deliberate addition to the brief's
                  columns: denied / expired / revoked / failed are materially
                  different outcomes to a reader, and lumping them under one
                  "ended" heading loses that. */}
              <StatusChip status={record.status} />
            </TableCell>
            <ProviderCell provider={record.provider} />
            <AccountCell accountName={record.account_name} accountId={record.account_id} />
            <TableCell>{record.role}</TableCell>
            {/* `resolved_at` is when the request reached its terminal state;
                fall back to expires_at for a grant that timed out without a
                separate resolution write. */}
            <TimeCell iso={record.resolved_at ?? record.expires_at} />
            <TableCell>
              <RequestAgainButton request={record} />
            </TableCell>
          </TableRow>
        ))}
      </Section>
    </div>
  );
}

/**
 * One `<h2>`-titled section wrapping a semantic table, carrying the three-way
 * empty split and the three-way error split established on the Requests page.
 *
 * Both splits exist because `items.length === 0` is NOT the end of iteration:
 * the API filters each DynamoDB page for authorization after reading it, and
 * this page filters AGAIN by email, so a page can arrive non-empty from the API
 * and still contribute nothing here. "Has more" derives SOLELY from
 * `next_token !== null` (via `hasNextPage`).
 */
function Section({
  id,
  title,
  caption,
  isPending,
  isError,
  error,
  hasMore,
  isFetchingMore,
  onRetry,
  onLoadMore,
  rowCount,
  countLabel,
  emptyTitle,
  emptyDescription,
  headers,
  children,
}: {
  id: string;
  title: string;
  caption: string;
  isPending: boolean;
  isError: boolean;
  error: unknown;
  hasMore: boolean;
  isFetchingMore: boolean;
  onRetry: () => void;
  onLoadMore: () => void;
  rowCount: number;
  /** eyebrow count marker (e.g. "N LIVE"), shown beside the h2 only
   * once the rows themselves are on screen — see the render guard below for
   * why it must not appear while pending or identity-gated. */
  countLabel?: string;
  emptyTitle: string;
  emptyDescription: string;
  headers: string[];
  children: React.ReactNode;
}) {
  const isEmpty = rowCount === 0;
  // Visible rows determine where the error appears. The query determines what to retry.
  const showErrorInstead = isError && isEmpty;
  const showErrorAlongside = isError && !isEmpty;
  // Keep Try again as the only action even if an empty page still has a token.
  const showLoadMore = hasMore && !isError;

  // The count marker renders ONLY alongside the rows themselves. Showing it
  // while pending or identity-gated would flash "0 LIVE" before the real
  // count is known — the exact false-negative this page is built to avoid.
  const showCount = Boolean(countLabel) && !showErrorInstead && !isPending && !isEmpty;

  return (
    <section className="mb-9" aria-labelledby={`${id}-heading`}>
      <div className="mb-3 flex items-baseline gap-2.5">
        <h2 id={`${id}-heading`} className="text-[15px] font-bold text-ink">
          {title}
        </h2>
        {showCount && (
          <span className="font-eyebrow text-[11px] font-bold tracking-[0.1em] text-status-live">
            {countLabel}
          </span>
        )}
      </div>

      {showErrorInstead ? (
        <ErrorState error={error} onRetry={onRetry} />
      ) : isPending ? (
        // Scoped per section so a test can assert THIS section is still
        // resolving — the identity gate is only observable as "busy while the
        // list query itself has already settled".
        <div className="space-y-2" aria-busy="true" data-testid={`${id}-busy`}>
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full rounded-xl bg-surface-raised animate-shimmer" />
          ))}
        </div>
      ) : isEmpty && !hasMore ? (
        // Terminal: the token is null, so iteration really is done.
        <EmptyState testId={`${id}-empty-terminal`} title={emptyTitle} description={emptyDescription} />
      ) : isEmpty ? (
        // NOT terminal. Saying "you have no access" here would be a lie: the
        // token is live, so rows may still be waiting on a later page.
        <EmptyState
          testId={`${id}-empty-more-pages`}
          title="Nothing on the pages loaded so far"
          description="The server filters each page for your access after reading it, so more pages may still hold results."
        />
      ) : (
        <div className="overflow-hidden rounded-[14px] border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">{caption}</caption>
            <TableHeader>
              <TableRow>
                {headers.map((header, index) => (
                  <TableHead key={header || `spacer-${index}`}>
                    {header || <span className="sr-only">Actions</span>}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>{children}</TableBody>
          </Table>
        </div>
      )}

      {showErrorAlongside && (
        <div className="mt-4">
          <ErrorState error={error} onRetry={onRetry} />
        </div>
      )}

      {/* Outside every branch above so it survives the empty-with-token case.
          Hidden while an error shows — Try again is the retry affordance there,
          and two competing buttons for the same fetch is a coin toss.

          The testid wrapper is rendered only WITH the control, so its presence
          is a real signal that this section has another page. An always-present
          wrapper around a conditionally-rendered button would resolve
          immediately and tell a test nothing. */}
      {showLoadMore && (
        <div data-testid={`${id}-load-more`}>
          <LoadMoreButton hasNext isLoading={isFetchingMore} onClick={onLoadMore} />
        </div>
      )}
    </section>
  );
}

function ProviderCell({ provider }: { provider: string }) {
  return (
    <TableCell>
      <span className="inline-flex items-center gap-2">
        <ProviderIcon provider={provider as Provider} />
        {provider}
      </span>
    </TableCell>
  );
}

/** `account_name` is NULLABLE on both RequestRecord and Grant (§7b). */
function AccountCell({
  accountName,
  accountId,
}: {
  accountName: string | null;
  accountId: string;
}) {
  return (
    <TableCell>
      <span className="inline-flex items-center gap-2">
        <span className="font-semibold text-ink">{accountName ?? DASH}</span>
        <span className="font-mono text-[10px] text-ink-muted">{accountId}</span>
      </span>
    </TableCell>
  );
}

/**
 * Every timestamp goes through lib/time — never a raw ISO string, and never in
 * an attribute either (`<time dateTime={iso}>` hides the raw value where no
 * text query can see it). The `title` carries the RELATIVE form, which is also
 * formatted.
 */
function TimeCell({ iso }: { iso: string | null }) {
  if (!iso) return <TableCell>{DASH}</TableCell>;
  return (
    <TableCell>
      <span title={formatRelative(iso)}>{formatDateTime(iso)}</span>
    </TableCell>
  );
}

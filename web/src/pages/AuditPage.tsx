import { useCallback, useEffect, useMemo } from "react";
import { Link, useSearchParams } from "react-router";
import { PageHeader } from "../components/layout/PageHeader";
import { RequestAnalytics } from "../components/RequestAnalytics";
import { FilterBar, type FilterField } from "../components/FilterBar";
import { ProviderIcon } from "../components/ProviderIcon";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { LoadMoreButton } from "../components/LoadMoreButton";
import { humanizeAction } from "../components/AuditTimeline";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { flattenPages, useAuditQuery } from "../api/queries";
import { retryList } from "../api/retryList";
import { useMe } from "../api/ApiProvider";
import type { AuditEvent, Provider } from "../api/types";
import { formatDateTime, formatRelative, lastNDays } from "../lib/time";
import {
  ACTOR_TYPE_OPTIONS,
  AUDIT_ACTION_OPTIONS,
  PROVIDER_OPTIONS,
  auditFiltersFromSearchParams,
  auditRangeError,
  providerOptions,
} from "../lib/searchParams";
import { useProviders } from "../hooks/useProviders";
import { canView } from "../lib/consolePermissions";

const DASH = "—";

/** How wide the default window is when the URL carries no range. */
const DEFAULT_RANGE_DAYS = 7;

/**
 * Actor-type badges. `user` is the overwhelming default and carries no badge —
 * labelling every human event "User" is noise that buries the two cases an
 * operator actually needs to spot. Mirrors AuditTimeline's table deliberately:
 * that one is covered by its own tests and coupling the two only to save three
 * lines would make a styling change there a table change here.
 */
const ACTOR_TYPE_BADGES: Record<string, string> = {
  system: "System",
  api_key: "API key",
  scim: "SCIM",
  oauth_user: "OAuth user",
};

/**
 * The organization-wide audit log over a date range.
 *
 * THREE shipped constraints shape this page and none of them are cosmetic:
 *
 * 1. **ADMINS AND `audit` VIEWERS ONLY.** `/v1/audit` refuses everyone else
 *    with 403 before any query runs (the log holds every user's
 *    activity and audit rows key on the ACTOR, so there is no sound per-user
 *    scope). The sidebar hides the link from everyone else, but a direct visit
 *    still lands here — hence the explicit refusal below.
 *
 * 2. **DATES ARE REQUIRED.** `from_date`/`to_date` are `Query(...)`, both
 *    `YYYY-MM-DD`, and `to_date` is INCLUSIVE. There is no half-open expansion
 *    anywhere in this file: the chosen day reaches the API verbatim.
 *
 * 3. **THE RANGE IS CAPPED AT 31 INCLUSIVE DAYS** and may not be inverted. Both
 *    are 422 `invalid_date_range`, and both are derivable client-side, so
 *    neither is ever sent.
 *
 * ORDERING IS PER-PAGE, NOT GLOBAL. Each date partition is read oldest-first
 * and only the current page is sorted server-side, so consecutive pages
 * interleave. Rows render in API order — a client-side sort would present that
 * interleaved sequence as a globally ordered stream, which it provably is not,
 * and would only reorder the pages already fetched anyway.
 *
 * READ-ONLY: Phase 3b renders no action control here or anywhere.
 */
export function AuditPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const me = useMe();
  const canRead = canView(me.data, "audit");
  // The detail page answers 404 for other people's requests without this.
  const canOpenRequests = canView(me.data, "requests");
  const providers = useProviders(canRead ? "all" : undefined);
  const providerFilterOptions = providers.data ? providerOptions(providers.data.items) : PROVIDER_OPTIONS;

  // Computed from the URL on every render rather than once on mount: it is only
  // consulted when a bound is absent, and deriving it here keeps the value the
  // effect writes and the value the query uses identical.
  const urlFrom = searchParams.get("from_date");
  const urlTo = searchParams.get("to_date");
  const fallback = useMemo(() => lastNDays(DEFAULT_RANGE_DAYS), []);

  const filters = useMemo(
    () => auditFiltersFromSearchParams(searchParams, fallback, providers.data?.items.map((item) => item.id)),
    [searchParams, fallback, providers.data],
  );

  // Push the defaulted range into the URL so the view is shareable and survives
  // a reload — `replace` so the bare /audit entry is not left in history for
  // Back to bounce off. Guarded on the URL values, not on the filters, so it
  // fires exactly once and never fights a user-chosen range.
  useEffect(() => {
    if (urlFrom && urlTo) return;
    const next = new URLSearchParams(searchParams);
    next.set("from_date", filters.from_date);
    next.set("to_date", filters.to_date);
    setSearchParams(next, { replace: true });
  }, [urlFrom, urlTo, filters.from_date, filters.to_date, searchParams, setSearchParams]);

  // The identity gate has THREE states and only ONE of them is a refusal.
  //
  //  - PENDING: `me.data` is undefined, which is NOT a refusal. Showing
  //    the refusal here accuses a legitimate admin of not being one for as long
  //    as /v1/me takes.
  //  - ERROR: `isPending` goes FALSE once a query errors, so a naive
  //    `!canRead` reads an errored identity as "not an admin" and
  //    reports a privilege verdict nobody reached.
  //  - RESOLVED, neither admin nor `audit` viewer: the one real refusal.
  const identityPending = me.isPending;
  const identityError = me.isError;
  const refused = Boolean(me.data) && !canRead;

  // Guaranteed-422 ranges never reach the wire (see auditRangeError).
  const rangeError = auditRangeError(filters.from_date, filters.to_date);

  // The gate is on the QUERY, not on the render. A render-only gate still
  // issues every doomed request; only `enabled` actually suppresses them.
  const query = useAuditQuery(filters, {
    enabled: canRead && rangeError === null && !(providers.isPending && searchParams.has("provider")),
  });
  const rows = flattenPages<AuditEvent>(query.data);

  const setFilter = useCallback(
    (name: string, value: string) => {
      const next = new URLSearchParams(searchParams);
      if (value) next.set(name, value);
      else next.delete(name);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  // Clear resets the OPTIONAL filters only. The dates are required, so wiping
  // them would mint a guaranteed 422 — the range survives, narrowed to the
  // default window rather than whatever the user had, which is the one thing a
  // "clear" can mean for a mandatory field.
  const clearFilters = useCallback(() => {
    const next = new URLSearchParams();
    next.set("from_date", fallback.from_date);
    next.set("to_date", fallback.to_date);
    setSearchParams(next, { replace: true });
  }, [fallback, setSearchParams]);

  // The label is human-facing; the `name` is the SHIPPED API param and the URL
  // key at once (see lib/searchParams.ts), so nothing translates between them.
  const fields: FilterField[] = [
    { name: "from_date", label: "From", type: "date", value: filters.from_date },
    { name: "to_date", label: "To", type: "date", value: filters.to_date },
    {
      name: "actor",
      label: "Actor",
      type: "text",
      value: searchParams.get("actor") ?? "",
      placeholder: "email or system",
    },
    {
      name: "action",
      label: "Action",
      type: "select",
      value: filters.action ?? "",
      options: AUDIT_ACTION_OPTIONS,
    },
    {
      name: "actor_type",
      label: "Actor type",
      type: "select",
      value: filters.actor_type ?? "",
      options: ACTOR_TYPE_OPTIONS,
    },
    {
      name: "provider",
      label: "Provider",
      type: "select",
      value: filters.provider ?? "",
      options: providerFilterOptions,
    },
  ];

  // "Has more" is derived SOLELY from next_token (via hasNextPage), never from
  // rows.length — an empty page can legitimately carry a live token.
  const hasMore = Boolean(query.hasNextPage);
  const isEmpty = rows.length === 0;

  // `isError` is true when ANY page's fetch fails, including fetchNextPage.
  // Replacing the table wholesale would discard every page already paged
  // through because page five hit a transient 503, so a failure arriving with
  // rows on screen is reported ALONGSIDE them instead.
  const showErrorInstead = query.isError && isEmpty;
  const showErrorAlongside = query.isError && !isEmpty;

  // While identity is unresolved the audit query is disabled, so `isPending`
  // stays true forever on its own — the busy state must key on identity too.
  const isBusy = identityPending || (canRead && rangeError === null && query.isPending);

  return (
    <>
      <PageHeader
        eyebrow="Audit log"
        title="Audit log"
        description="Every recorded action across the estate. Ordering is newest-first within a page; pages may interleave."
      />
      <FilterBar fields={fields} onChange={setFilter} onClear={clearFilters} />
      {canRead && !identityError && !isBusy && !rangeError && !showErrorInstead && (
        <RequestAnalytics events={rows} partial={hasMore || query.isError} />
      )}

      {identityError ? (
        // NOT the refusal: nobody checked admin-ness, the check itself failed.
        // Claiming "you are not an administrator" here would report a verdict
        // that was never reached.
        <ErrorState error={me.error} onRetry={() => void me.refetch()} />
      ) : refused ? (
        <div data-testid="audit-not-admin">
          <EmptyState
            title="Audit log access is required"
            description="The audit log records every user's activity. You need the audit log view to see it; an administrator can grant it."
          />
        </div>
      ) : rangeError ? (
        // Rendered instead of the table AND instead of a request: the API would
        // refuse this range with 422 invalid_date_range.
        <div data-testid="audit-range-invalid">
          <EmptyState title="This date range cannot be queried" description={rangeError} />
        </div>
      ) : showErrorInstead ? (
        <ErrorState error={query.error} onRetry={retryList(query)} />
      ) : isBusy ? (
        <div className="space-y-2" aria-busy="true" data-testid="audit-busy">
          {[0, 1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : isEmpty && !hasMore ? (
        // Terminal emptiness: the token is null, so iteration really is done.
        <EmptyState
          testId="empty-terminal"
          title="No audit events in this range"
          description="Try widening the date range or clearing a filter."
        />
      ) : isEmpty ? (
        // NOT terminal. The router post-filters each date partition AFTER
        // reading it, so an empty page with a live token means "nothing matched
        // here" — later pages may still hold events. Saying the range is empty
        // would be a claim about the audit record that is simply untrue.
        <EmptyState
          testId="empty-more-pages"
          title="No matching events on the pages loaded so far"
          description="Each day is filtered after it is read, so later pages may still hold matching events."
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">Audit log</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Provider</TableHead>
                <TableHead>Request</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((event) => (
                <AuditRow key={event.event_id} event={event} linkRequest={canOpenRequests} />
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {showErrorAlongside && (
        <div className="mt-4">
          <ErrorState error={query.error} onRetry={retryList(query)} />
        </div>
      )}

      {/* Outside every branch above so it renders in the empty-with-token case.
          Gated on `query.isError`, NOT on `showErrorAlongside`: an empty FIRST
          page carrying a live token whose next page then fails leaves isEmpty
          true, so the error takes the showErrorInstead door while hasMore stays
          true — the one case where the narrower gate would render both. */}
      <LoadMoreButton
        hasNext={hasMore && !query.isError}
        isLoading={query.isFetchingNextPage}
        onClick={() => void query.fetchNextPage()}
      />
    </>
  );
}

function AuditRow({ event, linkRequest }: { event: AuditEvent; linkRequest: boolean }) {
  const badge = ACTOR_TYPE_BADGES[event.actor_type];

  return (
    <TableRow>
      {/* Every timestamp goes through lib/time — never a raw ISO string, and
          never in an attribute either (no <time dateTime={iso}>). */}
      <TableCell>
        <span title={formatRelative(event.timestamp)}>{formatDateTime(event.timestamp)}</span>
      </TableCell>
      {/* humanizeAction is the SINGLE definition of this mapping, imported from
          AuditTimeline where its nine cases are already tested. */}
      <TableCell>{humanizeAction(event.action)}</TableCell>
      <TableCell>
        <span className="inline-flex items-center gap-2">
          {event.actor}
          {badge && (
            <span
              data-testid="actor-type-badge"
              className="rounded border border-border-subtle bg-surface-raised px-1.5 py-px font-eyebrow text-[9px] font-bold tracking-[0.08em] text-ink-muted"
            >
              {badge}
            </span>
          )}
        </span>
      </TableCell>
      {/* `provider` is NULLABLE — a sync event carries none. Never render the
          string "null", and never hand null to ProviderIcon. */}
      <TableCell>
        {event.provider ? (
          <span className="inline-flex items-center gap-2">
            <ProviderIcon provider={event.provider as Provider} />
            {event.provider}
          </span>
        ) : (
          DASH
        )}
      </TableCell>
      {/* `request_id` is NULLABLE too: a link when there is a request the viewer
          can open, plain text when they cannot, a dash when there is none. A link to /requests/null would 404 on a
          record that never existed. */}
      <TableCell>
        {event.request_id && !linkRequest ? (
          <span className="font-mono text-xs">{event.request_id}</span>
        ) : event.request_id ? (
          <Link
            to={`/requests/${event.request_id}`}
            className="font-mono text-xs text-accent underline-offset-2 hover:underline"
          >
            {event.request_id}
          </Link>
        ) : (
          DASH
        )}
      </TableCell>
    </TableRow>
  );
}

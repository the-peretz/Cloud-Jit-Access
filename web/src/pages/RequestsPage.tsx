import { Fragment, useCallback, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { PageHeader } from "../components/layout/PageHeader";
import { RequestAnalytics } from "../components/RequestAnalytics";
import { FilterBar, type FilterField } from "../components/FilterBar";
import { StatusChip } from "../components/StatusChip";
import { ProviderIcon } from "../components/ProviderIcon";
import { TargetCell } from "../components/TargetCell";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { LoadMoreButton } from "../components/LoadMoreButton";
import type { GitHubRequestCreated } from "../api/types";
import { githubStatusLabel } from "../lib/githubDisplay";
import { NewRequestDialog } from "../components/NewRequestDialog";
import { MyGitHubRequests } from "../components/MyGitHubRequests";
import { ApprovalActions } from "../components/ApprovalActions";
import { Button } from "../components/ui/button";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { flattenPages, useRequestsQuery } from "../api/queries";
import { retryList } from "../api/retryList";
import { useMe } from "../api/ApiProvider";
import type { Provider, RequestRecord } from "../api/types";
import { formatDateTime, formatRelative } from "../lib/time";
import { PROVIDER_OPTIONS, STATUS_OPTIONS, filtersFromSearchParams, providerOptions } from "../lib/searchParams";
import { useProviders } from "../hooks/useProviders";
import { canView } from "../lib/consolePermissions";

const DASH = "—";

/** Column count for the expanded row's `colSpan`: expander + 6 data + link + actions. */
const COLUMN_COUNT = 9;

/**
 * List of access requests, with a "New request" entry point (Task 9) and
 * inline Approve/Deny (Task 10). `ApprovalActions` renders nothing for anyone
 * but admins and `requests` editors — the API is the real authority (403).
 */
export function RequestsPage() {
  // Identity gates the "Requester" filter below, for admins and `requests` viewers. `ApprovalActions`
  // runs its own `useMe()` per row rather than taking a prop; both share one
  // cached ["me"] query, so this adds no request.
  const me = useMe();
  const seesAll = canView(me.data, "requests");
  const providers = useProviders();
  const providerFilterOptions = providers.data ? providerOptions(providers.data.items) : PROVIDER_OPTIONS;
  const [searchParams, setSearchParams] = useSearchParams();
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [newRequestOpen, setNewRequestOpen] = useState(false);
  const [githubCreated, setGithubCreated] = useState<GitHubRequestCreated | null>(null);

  // The URL is the source of truth; the query key derives from it, so a filter
  // edit starts a fresh query rather than replaying a token minted under the
  // old filters (which would be 400 invalid_next_token).
  const filters = useMemo(
    () => filtersFromSearchParams(searchParams, { seesAll, providers: providers.data?.items.map((item) => item.id) }),
    [searchParams, seesAll, providers.data],
  );
  // Feature 3: this is the estate-wide admin/operator view of in-flight
  // requests, so it opts into auto-poll (queries.ts pollWhileNonTerminal).
  // HomePage calls the same hook without this — its rows are pre-filtered to
  // terminal statuses only, so polling there would fire for nothing.
  const query = useRequestsQuery(filters, {
    poll: true,
    enabled: !(providers.isPending && searchParams.has("provider")),
  });
  const rows = flattenPages<RequestRecord>(query.data);

  const setFilter = useCallback(
    (name: string, value: string) => {
      const next = new URLSearchParams(searchParams);
      if (value) next.set(name, value);
      else next.delete(name);
      setSearchParams(next, { replace: true });
      // Row identity is page-relative once the result set changes; keeping old
      // expansion state would re-open unrelated rows.
      setExpanded({});
    },
    [searchParams, setSearchParams],
  );

  const clearFilters = useCallback(() => {
    setSearchParams(new URLSearchParams(), { replace: true });
    setExpanded({});
  }, [setSearchParams]);

  const fields: FilterField[] = [
    {
      name: "status",
      label: "Status",
      type: "select",
      value: searchParams.get("status") ?? "",
      options: STATUS_OPTIONS,
    },
    {
      name: "provider",
      label: "Provider",
      type: "select",
      value: filters.provider ?? "",
      options: providerFilterOptions,
    },
    // Only for someone who sees everyone's rows: `requester=` is honored for
    // them and DISCARDED for everyone else, whose scope the API forces to their
    // own address (routers/requests.py `list_requests`). Shown to anyone else it is a control that silently does nothing — type a
    // colleague's address and your own rows come back. Fails CLOSED while
    // `useMe()` is pending, so an unresolved identity never flashes it.
    ...(seesAll
      ? ([
          {
            name: "requester",
            label: "Requester",
            type: "text",
            value: searchParams.get("requester") ?? "",
            placeholder: "email",
          },
        ] as FilterField[])
      : []),
    {
      // Case-insensitive SUBSTRING of the account id server-side
      // (routers/requests.py::_post_filter), so a partial id narrows the
      // list. NOT name: request rows carry account_id only.
      name: "account",
      label: "Account ID",
      type: "text",
      value: searchParams.get("account") ?? "",
      placeholder: "full or partial ID",
    },
    // Day strings straight through: `to_date` is INCLUSIVE server-side.
    { name: "from_date", label: "From", type: "date", value: searchParams.get("from_date") ?? "" },
    { name: "to_date", label: "To", type: "date", value: searchParams.get("to_date") ?? "" },
  ];

  const toggleRow = useCallback((id: string) => {
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));
  }, []);

  // "Has more" is derived SOLELY from next_token (via hasNextPage), never from
  // rows.length — an empty page can legitimately carry a live token.
  const hasMore = Boolean(query.hasNextPage);
  const isEmpty = rows.length === 0;

  // `isError` is true when ANY page's fetch fails, including fetchNextPage.
  // Replacing the table wholesale would discard every page the user has
  // already paged through because page five hit a transient 503, so a failure
  // that arrives with rows on screen is reported ALONGSIDE them instead.
  const showErrorInstead = query.isError && isEmpty;
  const showErrorAlongside = query.isError && !isEmpty;

  return (
    <>
      <PageHeader
        eyebrow="Requests"
        title="Requests"
        description="Every access request across providers. Admins and request editors can approve or deny inline."
        actions={<Button onClick={() => setNewRequestOpen(true)}>New request</Button>}
      />
      {/* Unmounted entirely while closed, not merely hidden via `open={false}`:
          the dialog's own hooks (useMe, useAccounts, useRoles) would
          otherwise fire on every visit to this page for a picker nobody
          opened. `NewRequestDialog`'s internal `if (!open) return null` stays
          as belt-and-braces for any caller that mounts it unconditionally. */}
      {newRequestOpen && (
        <NewRequestDialog
          open={newRequestOpen}
          onOpenChange={setNewRequestOpen}
          onGitHubCreated={setGithubCreated}
        />
      )}
      {githubCreated && (
        <div
          role="status"
          data-testid="github-request-created"
          className="mb-4 flex items-start justify-between gap-3 rounded-lg border border-border-subtle bg-surface-raised px-3 py-2 text-sm text-ink"
        >
          <span>
            {githubCreated.target_kind === "team" ? (
              <>GitHub request to join the team {githubCreated.team_name ?? githubCreated.team_id} is </>
            ) : (
              <>
                GitHub request for {githubCreated.repository_name ?? "the repository"} ({githubCreated.role}) is{" "}
              </>
            )}
            <strong>{githubStatusLabel(githubCreated.status)}</strong>.
          </span>
          <Button variant="ghost" size="sm" onClick={() => setGithubCreated(null)}>
            Dismiss
          </Button>
        </div>
      )}
      <MyGitHubRequests />
      <FilterBar fields={fields} onChange={setFilter} onClear={clearFilters} />
      {!query.isPending && !showErrorInstead && (
        <RequestAnalytics requests={rows} partial={hasMore || query.isError} />
      )}

      {showErrorInstead ? (
        <ErrorState error={query.error} onRetry={retryList(query)} />
      ) : query.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-11 rounded-[10px] bg-surface-raised animate-shimmer" />
          ))}
        </div>
      ) : isEmpty && !hasMore ? (
        // Terminal emptiness: the token is null, so iteration really is done.
        <EmptyState
          testId="empty-terminal"
          title="No requests match these filters"
          description="Try widening the date range or clearing a filter."
        />
      ) : isEmpty ? (
        // NOT terminal. The API filters for authorization AFTER reading each
        // DynamoDB page, so an empty page with a live token means "nothing for
        // you here" — more pages follow. Claiming "no requests match" would be
        // an outright lie, and auto-fetching could loop over many empty pages
        // (the router documents five in a row), so the user is told the truth
        // and given the control.
        <EmptyState
          testId="empty-more-pages"
          title="No matching requests on the pages loaded so far"
          description="The server filters each page for your access after reading it, so more pages may still hold results."
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">Access requests</caption>
            <TableHeader>
              <TableRow>
                <TableHead>
                  <span className="sr-only">Details</span>
                </TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Provider</TableHead>
                <TableHead>Requester</TableHead>
                <TableHead>Account</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>
                  <span className="sr-only">Open</span>
                </TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((record) => (
                <RequestRow
                  key={record.request_id}
                  record={record}
                  isOpen={Boolean(expanded[record.request_id])}
                  onToggle={toggleRow}
                />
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
          Hidden while ANY error is showing — Try again is the retry affordance
          there, and two competing buttons for the same fetch is a coin toss.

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

function RequestRow({
  record,
  isOpen,
  onToggle,
}: {
  record: RequestRecord;
  isOpen: boolean;
  onToggle: (id: string) => void;
}) {
  const detailId = `request-detail-${record.request_id}`;
  // account_name is NULLABLE — never call a string method on it, and never let
  // a null render as the text "null".
  const accountName = record.account_name ?? DASH;

  return (
    <Fragment>
      <TableRow>
        <TableCell>
          <button
            type="button"
            aria-expanded={isOpen}
            aria-controls={detailId}
            onClick={() => onToggle(record.request_id)}
            className="rounded px-1 text-ink-muted hover:text-ink"
          >
            <span className="sr-only">
              {isOpen ? "Hide details" : "Show details"} for {record.request_id}
            </span>
            <span aria-hidden="true">{isOpen ? "▾" : "▸"}</span>
          </button>
        </TableCell>
        <TableCell>
          <StatusChip status={record.status} />
        </TableCell>
        <TableCell>
          <span className="inline-flex items-center gap-2">
            <ProviderIcon provider={record.provider as Provider} />
            {record.provider}
          </span>
        </TableCell>
        <TableCell>{record.requester}</TableCell>
        <TableCell>
          {/* Task 23: a github row's target is a REPOSITORY, and the
              `account_id` slot carries its id. `TargetCell` renders the
              label from server-supplied values and links only when the
              catalog gave a real owner/name pair. */}
          <TargetCell row={record} fallbackName={accountName} idClassName="text-xs" />
        </TableCell>
        <TableCell>{record.role}</TableCell>
        <TableCell>
          {/* Every timestamp goes through lib/time — never a raw ISO string. */}
          <span title={formatRelative(record.created_at)}>{formatDateTime(record.created_at)}</span>
        </TableCell>
        <TableCell>
          <Link to={`/requests/${record.request_id}`} className="text-accent underline">
            {record.request_id}
          </Link>
        </TableCell>
        <TableCell>
          <ApprovalActions request={record} />
        </TableCell>
      </TableRow>

      {isOpen && (
        <TableRow>
          <TableCell colSpan={COLUMN_COUNT} className="bg-canvas">
            <dl
              id={detailId}
              className="grid grid-cols-2 gap-x-8 gap-y-3 px-2 py-3 text-sm lg:grid-cols-4"
            >
              <Detail label="Permission" value={record.role} />
              <Detail
                label="Timing"
                value={`Created ${formatDateTime(record.created_at)}${
                  record.expires_at ? ` · expires ${formatDateTime(record.expires_at)}` : ""
                }`}
              />
              <Detail
                label="Target"
                value={`${record.provider} · ${accountName} (${record.account_id})`}
              />
              <Detail label="Source" value={record.source} />
              <Detail label="Approver" value={record.approver ?? DASH} />
              <div className="col-span-2">
                <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted">
                  Justification
                </dt>
                <dd className="mt-1.5 text-ink">{record.justification}</dd>
              </div>
              {/* Only when the server actually recorded one. */}
              {record.denial_reason && (
                <div className="col-span-2 rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2.5">
                  <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-status-fail">
                    {record.status === "failed" ? "Why it failed" : "Denial reason"}
                  </dt>
                  <dd className="mt-1.5 text-ink">{record.denial_reason}</dd>
                </div>
              )}
            </dl>
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted">
        {label}
      </dt>
      <dd className="mt-1.5 break-words text-ink">{value}</dd>
    </div>
  );
}

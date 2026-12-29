import { useCallback, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { PageHeader } from "../components/layout/PageHeader";
import { FilterBar, type FilterField } from "../components/FilterBar";
import { StatusChip } from "../components/StatusChip";
import { ProviderIcon } from "../components/ProviderIcon";
import { TargetCell } from "../components/TargetCell";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { LoadMoreButton } from "../components/LoadMoreButton";
import { RevokeConfirmDialog } from "../components/RevokeConfirmDialog";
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
import { flattenPages, useGrantsQuery } from "../api/queries";
import { retryList } from "../api/retryList";
import { useMe } from "../api/ApiProvider";
import type { Grant, Provider } from "../api/types";
import { formatDateTime, formatRelative } from "../lib/time";
import { PROVIDER_OPTIONS, grantFiltersFromSearchParams, providerOptions } from "../lib/searchParams";
import { useProviders } from "../hooks/useProviders";
import { canEdit, canView } from "../lib/consolePermissions";

const DASH = "—";

/**
 * Every access grant that is currently live, across every user the caller may
 * see. (An admin or a console `requests` viewer sees the estate; everyone else
 * is scoped to their own grants server-side.)
 *
 * SEARCH IS NOT FREE TEXT. The plan called for a single `q` box searching
 * "user, account, or role"; `/v1/grants` has no such parameter. Its shipped
 * params are `active, provider, requester, account, limit, next_token`, so the
 * search surface is exactly three controls that map onto real params. There is
 * deliberately NO role filter: the API cannot serve one, and a client-side one
 * could only filter the pages already fetched — it would report "1 result" on
 * page 1 of a 30-page estate and look authoritative doing it. Role search is a
 * Phase 4 API gap, not a UI shortcut.
 *
 * Admins and console `requests` editors get an inline Revoke on every row
 * (their own grants included) — the same UI-only `canEdit` gate as
 * `ApprovalActions`; the API is the real authority.
 */
export function ExplorerPage() {
  const me = useMe();
  // Seeing everyone's rows and acting on them are separate: Revoke needs
  // `edit`.
  const mayRevoke = canEdit(me.data, "requests");
  const seesAll = canView(me.data, "requests");
  const providers = useProviders(seesAll ? "all" : undefined);
  const providerFilterOptions = providers.data ? providerOptions(providers.data.items) : PROVIDER_OPTIONS;
  const [revokeTarget, setRevokeTarget] = useState<Grant | null>(null);
  const [searchParams, setSearchParams] = useSearchParams();

  // The URL is the source of truth. Memoising on `searchParams` keeps the query
  // key stable between renders, and changing a filter mints a NEW key — which
  // starts a fresh, tokenless query rather than replaying a cursor bound to the
  // old filter set (§7b: that replay is 400 invalid_next_token).
  const filters = useMemo(
    () => grantFiltersFromSearchParams(searchParams, { seesAll, providers: providers.data?.items.map((item) => item.id) }),
    [searchParams, seesAll, providers.data],
  );
  const query = useGrantsQuery(filters, {
    enabled: !(searchParams.has("provider") && (me.isPending || providers.isPending)),
  });
  const rows = flattenPages<Grant>(query.data);

  const setFilter = useCallback(
    (name: string, value: string) => {
      const next = new URLSearchParams(searchParams);
      if (value) next.set(name, value);
      else next.delete(name);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const clearFilters = useCallback(() => {
    setSearchParams(new URLSearchParams(), { replace: true });
  }, [setSearchParams]);

  // The label is human-facing; the `name` is the SHIPPED API param and the URL
  // key at once (see lib/searchParams.ts), so nothing translates between them.
  //
  // The "User" field shows only to someone who sees everyone's rows:
  // `requester=` is honored for them and DISCARDED for everyone else, whose scope the API forces to their own address by EXACT
  // match (routers/grants.py `list_grants` -- `requester_scope`). For them, `requester=` now matches as a case-insensitive SUBSTRING of the
  // requester's email server-side (`requester_filter`), same rule as the
  // Account ID box below, so a partial address narrows instead of requiring
  // the full one. Shown to anyone else it is a control that silently does
  // nothing — type a colleague's address and your own rows come back. It
  // fails CLOSED while `useMe()` is pending, so an unresolved identity never
  // flashes the control.
  const fields: FilterField[] = [
    {
      name: "provider",
      label: "Provider",
      type: "select",
      value: filters.provider ?? "",
      options: providerFilterOptions,
    },
    ...(seesAll
      ? ([
          {
            name: "requester",
            label: "User",
            type: "text",
            value: searchParams.get("requester") ?? "",
            placeholder: "email or partial",
          },
        ] as FilterField[])
      : []),
    {
      // Matches a case-insensitive SUBSTRING of the account id server-side
      // (core/grants.py), so a partial id narrows the listing. NOT name:
      // grant rows carry account_id, and resolving names to filter a
      // post-filtered page would cost a lookup per row. The placeholder says
      // "ID" rather than "name or ID" so it does not promise name search the
      // endpoint cannot serve.
      name: "account",
      label: "Account ID",
      type: "text",
      value: searchParams.get("account") ?? "",
      placeholder: "full or partial ID",
    },
  ];

  // "Has more" is derived SOLELY from next_token (via hasNextPage), never from
  // rows.length — an empty page can legitimately carry a live token.
  const hasMore = Boolean(query.hasNextPage);
  const isEmpty = rows.length === 0;

  // `isError` is true when ANY page's fetch fails, including fetchNextPage.
  // Replacing the table wholesale would discard every page the user has already
  // paged through because page five hit a transient 503, so a failure arriving
  // with rows on screen is reported ALONGSIDE them instead.
  const showErrorInstead = query.isError && isEmpty;
  const showErrorAlongside = query.isError && !isEmpty;

  return (
    <>
      <PageHeader
        eyebrow="Explorer"
        title="Explorer"
        description="Every access grant that is live right now. Admins and request editors can revoke inline."
      />

      {revokeTarget && (
        <RevokeConfirmDialog
          grant={revokeTarget}
          open={revokeTarget !== null}
          onOpenChange={(open) => {
            if (!open) setRevokeTarget(null);
          }}
        />
      )}
      <FilterBar fields={fields} onChange={setFilter} onClear={clearFilters} />

      {showErrorInstead ? (
        <ErrorState error={query.error} onRetry={retryList(query)} />
      ) : query.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : isEmpty && !hasMore ? (
        // Terminal emptiness: the token is null, so iteration really is done.
        <EmptyState
          testId="empty-terminal"
          title="No active grants match these filters"
          description="Try clearing a filter, or check the Requests page for access that has already ended."
        />
      ) : isEmpty ? (
        // NOT terminal. The API filters for authorization AFTER reading each
        // DynamoDB page, so an empty page with a live token means "nothing for
        // you here" — more pages follow. Claiming there are no active grants
        // would be an outright lie about who holds access right now.
        <EmptyState
          testId="empty-more-pages"
          title="No matching grants on the pages loaded so far"
          description="The server filters each page for your access after reading it, so more pages may still hold grants."
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">Active grants</caption>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Provider</TableHead>
                <TableHead>Account</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Granted</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((grant) => (
                <GrantRow
                  key={grant.request_id}
                  grant={grant}
                  mayRevoke={mayRevoke}
                  onRevoke={() => setRevokeTarget(grant)}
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

function GrantRow({
  grant,
  mayRevoke,
  onRevoke,
}: {
  grant: Grant;
  mayRevoke: boolean;
  onRevoke: () => void;
}) {
  // account_name is NULLABLE — never call a string method on it, and never let
  // a null render as the text "null".
  const accountName = grant.account_name ?? DASH;

  return (
    <TableRow>
      {/* The grant's identity field is `requester` — there is no `user_email`
          and no `grant_id` on the shipped schema. */}
      <TableCell>{grant.requester}</TableCell>
      <TableCell>
        <span className="inline-flex items-center gap-2">
          <ProviderIcon provider={grant.provider as Provider} />
          {grant.provider}
        </span>
      </TableCell>
      <TableCell>
        {/* Task 23 — see RequestsPage's identical cell. */}
        <TargetCell row={grant} fallbackName={accountName} idClassName="text-[10px]" />
      </TableCell>
      <TableCell>{grant.role}</TableCell>
      {/* Every timestamp goes through lib/time — never a raw ISO string, and
          never in an attribute either (no <time dateTime={iso}>). Both fields
          are nullable and format to a dash. */}
      <TableCell>
        <span title={formatRelative(grant.granted_at)}>{formatDateTime(grant.granted_at)}</span>
      </TableCell>
      <TableCell>
        <span title={formatRelative(grant.expires_at)}>{formatDateTime(grant.expires_at)}</span>
      </TableCell>
      <TableCell>
        {/* Grants reuse the ELEVEN-member request status vocabulary — a
            still-provisioning `grant_pending` row is a legitimate member of
            `?active=true` and is shown as-is, not filtered out. */}
        <StatusChip status={grant.status} />
      </TableCell>
      <TableCell>
        {/* Edit-gated, UI-only — the API is the real authority (403
            otherwise). No client-side status gate either: this list is
            already server-scoped to active=true, and a 409 on a grant that
            just ended is a normal, handled outcome (see RevokeConfirmDialog /
            lib/adminActionError.ts), not something to pre-filter here. */}
        {mayRevoke && (
          <Button
            size="sm"
            variant="outline"
            aria-label={`Revoke access for request ${grant.request_id}`}
            onClick={onRevoke}
          >
            Revoke
          </Button>
        )}
      </TableCell>
    </TableRow>
  );
}

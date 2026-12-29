// web/src/api/queries.ts
//
// The shared TanStack Query bindings for the paginated list endpoints.
// Tasks 9, 10 and 11 consume these — the pagination rules below are encoded
// here ONCE so no page has to re-derive them.
//
// TWO RULES, both non-obvious and both load-bearing:
//
// 1. TERMINATE ON `next_token === null`, NEVER on `items.length`.
//    The API applies authorization filtering AFTER reading each DynamoDB page,
//    so `{items: [], next_token: "t"}` is normal and means "nothing for you on
//    this page, but more pages follow". `getNextPageParam` therefore looks only
//    at the token, and returns `undefined` to signal the end.
//
//    On the pinned @tanstack/query-core 5.101.4, `undefined` and `null` are
//    ACTUALLY EQUIVALENT here: `hasNextPage` is
//    `getNextPageParam(...) != null` (infiniteQueryBehavior.js:107-110) — a
//    LOOSE inequality, so either value terminates. `undefined` is used anyway
//    because it is what the documented API asks for, and a future version
//    tightening that to `!==` would silently make `null` mean "one more page,
//    forever". No test enforces this (none can, on this version) — it is
//    future-proofing, not a guard against present-day breakage.
//
// 2. A `next_token` IS BOUND TO THE FILTERS THAT MINTED IT.
//    Replaying one after any filter change is `400 invalid_next_token` (the
//    routers validate a cursor fingerprint). The filter object is part of every
//    query key, so changing a filter starts a FRESH query with a clean token
//    rather than replaying a stale one. Never hand-manage tokens across filter
//    edits.
import { useInfiniteQuery, type InfiniteData } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { AuditFilters, GrantFilters, RequestFilters } from "./client";
import { NON_TERMINAL_STATUSES, type Page, type RequestRecord } from "./types";

/**
 * `next_token` is opaque: forward exactly what the server returned and never
 * parse, decode or synthesise one.
 *
 * The filter object is a fresh identity on every render, which is fine —
 * TanStack hashes query keys structurally, so equal filters are the same key.
 */
/**
 * Auto-poll while any row LOADED SO FAR is non-terminal (Feature 3): AWS
 * grants sit in `grant_pending` for ~40-60s while Identity Center
 * provisions, and without this the list only learns the outcome on a manual
 * navigation/refresh.
 *
 * Uses TanStack v5's FUNCTION form of `refetchInterval` — it re-evaluates
 * after every fetch, so polling stops itself the moment every loaded row
 * settles rather than running forever on a page nobody is watching change.
 *
 * Honest cost: this is an infinite query, so each background refetch
 * RE-WALKS every page already loaded (not just the last one) — fine at the
 * page counts this UI deals with, but not free.
 *
 * `refetchIntervalInBackground` is deliberately left at its default
 * (`false`): a hidden tab should not keep firing this every 10s.
 */
function pollWhileNonTerminal(query: {
  state: { data?: InfiniteData<Page<RequestRecord>> };
}): number | false {
  const rows = flattenPages<RequestRecord>(query.state.data);
  return rows.some((row) => NON_TERMINAL_STATUSES.has(row.status)) ? 10_000 : false;
}

/**
 * `options.poll` mirrors `useAuditQuery`'s `options.enabled` shape: an
 * opt-in argument so only the call sites that need the behaviour (the
 * Requests page) pay for it. Defaults to `false` — HomePage's
 * `useRequestsQuery({})` call applies NO server filter and then post-filters
 * client-side to ended (terminal) rows, so polling there
 * would fire on an interval with nothing left to learn.
 */
export function useRequestsQuery(filters: RequestFilters, options: { poll?: boolean; enabled?: boolean } = {}) {
  const api = useApi();
  return useInfiniteQuery({
    queryKey: ["requests", filters],
    queryFn: ({ pageParam }) => api.listRequests(filters, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_token ?? undefined,
    refetchInterval: options.poll ? pollWhileNonTerminal : undefined,
    enabled: options.enabled ?? true,
  });
}

export function useGrantsQuery(filters: GrantFilters, options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useInfiniteQuery({
    queryKey: ["grants", filters],
    queryFn: ({ pageParam }) => api.listGrants(filters, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_token ?? undefined,
    enabled: options.enabled ?? true,
  });
}

/**
 * Admins and console `audit` viewers only (`403 not_authorized` otherwise), and
 * `from_date`/`to_date` are REQUIRED, spanning at most 31 days — see AuditFilters in client.ts.
 *
 * `enabled` exists because BOTH of those constraints are knowable before the
 * request goes out, and this is the only endpoint where that is true:
 *
 *  - `/v1/me` already says whether the caller may read it, so anyone else's
 *    request is a guaranteed 403 and firing it burns a round trip to learn
 *    something already in hand.
 *  - An inverted or over-31-day range is a guaranteed `422 invalid_date_range`,
 *    derivable from two day strings.
 *
 * A render-only gate would suppress neither request. Defaults to true, so
 * nothing else that calls this hook changes behaviour.
 */
export function useAuditQuery(filters: AuditFilters, options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useInfiniteQuery({
    queryKey: ["audit", filters],
    queryFn: ({ pageParam }) => api.listAudit(filters, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_token ?? undefined,
    enabled: options.enabled ?? true,
  });
}

/**
 * Flatten infinite-query pages into one row array for a table.
 *
 * Structurally matches v5's `InfiniteData<Page<T>>` without a cast. Note this
 * returning `[]` says NOTHING about whether iteration is complete — pair it
 * with `hasNextPage` before rendering any "no results" copy.
 */
export function flattenPages<T>(data: { pages: Page<T>[] } | undefined): T[] {
  return data?.pages.flatMap((page) => page.items) ?? [];
}

// web/src/lib/searchParams.ts
//
// The URL is the SOURCE OF TRUTH for list filters: every filtered view is
// linkable, survives a reload, and restores from browser history.
//
// The URL keys are the SHIPPED API parameter names verbatim (`from_date`,
// `to_date`, `requester`, `account`, ...). That is deliberate and load-bearing:
// with the URL key equal to the API key, `FilterBar`'s field `name` doubles as
// the filter key, `setFilter` needs no translation table, and
// `searchParamsFromFilters` is a genuine round-trip of
// `filtersFromSearchParams`. A prettier URL vocabulary would put an unenforced
// mapping layer between three places that must agree.
//
// Tasks 9/10/11 reuse this module — see the task-7 report before changing a key.
import type { AuditFilters, GrantFilters, RequestFilters } from "../api/client";
import type { Provider, ProviderInfo, RequestStatus } from "../api/types";
import { humanizeAction } from "../components/AuditTimeline";

/**
 * All ELEVEN shipped statuses (routers/requests.py's `?status=` Literal
 * allowlist). Offering fewer would make in-flight rows unfilterable; offering
 * more is a 422 from FastAPI.
 */
const STATUSES: readonly RequestStatus[] = [
  "pending",
  "initializing",
  "processing",
  "approved",
  "grant_pending",
  "finalizing",
  "granted",
  "denied",
  "expired",
  "revoked",
  "failed",
];

export const LEGACY_PROVIDER_IDS = ["aws", "tencent", "alicloud"] as const;
const LEGACY_LABELS: Record<string, string> = {
  aws: "AWS",
  tencent: "Tencent",
  alicloud: "Alibaba Cloud",
};

/** The AWS-sandbox lease lane as a rule provider id (`provider_catalog.py`). */
export const SANDBOX_PROVIDER_ID = "aws-sandbox";

/** GitHub team membership as a rule provider id (`provider_catalog.py`). */
export const GITHUB_TEAM_PROVIDER_ID = "github-team";

const RULE_PROVIDER_LABELS: Record<string, string> = {
  [GITHUB_TEAM_PROVIDER_ID]: "GitHub teams",
  [SANDBOX_PROVIDER_ID]: "AWS sandbox (lease)",
};

/** A rule provider id as shown in the rules editor; ids without a friendlier name show verbatim. */
export function ruleProviderLabel(id: string): string {
  return RULE_PROVIDER_LABELS[id] ?? id;
}

export function orderProviderIds(ids: readonly string[]): string[] {
  const uniqueIds = [...new Set(ids)];
  const available = new Set(uniqueIds);
  return [
    ...LEGACY_PROVIDER_IDS.filter((id) => available.has(id)),
    ...uniqueIds.filter((id) => !(LEGACY_PROVIDER_IDS as readonly string[]).includes(id)),
  ];
}

type ProviderOption = { value: string; label: string };
export type GroupedProviderOption = ProviderOption & { members?: ProviderOption[] };

function orderedProviders(providers: ProviderInfo[]): ProviderInfo[] {
  const byId = new Map<string, ProviderInfo>();
  for (const provider of providers) {
    if (!byId.has(provider.id)) byId.set(provider.id, provider);
  }
  return orderProviderIds([...byId.keys()]).map((id) => byId.get(id)!);
}

function providerOption(provider: ProviderInfo): ProviderOption {
  return { value: provider.id, label: LEGACY_LABELS[provider.id] ?? provider.display_name };
}

export function providerOptions(providers: ProviderInfo[]): ProviderOption[] {
  return orderedProviders(providers).map(providerOption);
}

export function groupedProviderOptions(providers: ProviderInfo[]): GroupedProviderOption[] {
  const options: GroupedProviderOption[] = [];
  const groups = new Map<string, ProviderOption[]>();
  for (const provider of orderedProviders(providers)) {
    const { group, group_label } = provider;
    if (!group) {
      options.push(providerOption(provider));
      continue;
    }
    const value = "group:" + group.toLowerCase();
    let members = groups.get(value);
    if (!members) {
      members = [];
      groups.set(value, members);
      options.push({ value, label: group, members });
    }
    members.push({ value: provider.id, label: group_label ?? provider.display_name });
  }
  return options;
}

/**
 * "grant_pending" → "Grant pending". Mirrors StatusChip's humanise: unescape
 * the underscore BEFORE capitalising, or the dropdown reads "Grant_pending".
 * Deliberately duplicated rather than shared — StatusChip's copy is covered by
 * its own tests, and coupling the two only to save four lines would make a
 * styling change there a filter-vocabulary change here.
 */
function humaniseStatus(status: string): string {
  const spaced = status.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export const STATUS_OPTIONS: Array<{ value: string; label: string }> = STATUSES.map((status) => ({
  value: status,
  label: humaniseStatus(status),
}));

/** Display names the providers actually use — not a humanised wire value. */
export const PROVIDER_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "aws", label: "AWS" },
  { value: "tencent", label: "Tencent" },
  { value: "alicloud", label: "Alibaba Cloud" },
];

/**
 * Task 23 — GitHub, kept as its OWN constant and deliberately NOT a member of
 * `PROVIDER_OPTIONS`.
 *
 * This mirrors exactly what Task 22 did with `GITHUB_SYSTEM_OPTION` in the
 * Slack picker, and for the same structural reason: `PROVIDER_OPTIONS` is the
 * list the account-derived pickers and the list-page FILTERS iterate. GitHub
 * has no rows in the accounts table (`GET /v1/accounts?provider=github`
 * returns 200/empty by design), so a naive append would be filtered straight
 * back out of the new-request picker while ALSO appearing as a list filter
 * that can currently return nothing.
 *
 * Keeping it out of `PROVIDER_OPTIONS` means no existing iteration can pick it
 * up by accident; the one place that wants it unions it in explicitly.
 */
export const GITHUB_PROVIDER_OPTION: { value: string; label: string } = {
  value: "github",
  label: "GitHub",
};

/** The shipped day-string shape: `YYYY-MM-DD`, which the router regex-validates. */
const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Read filters out of the URL, dropping anything outside the shipped
 * vocabulary so a hand-edited or stale URL cannot produce a 422.
 *
 * Dates pass through UNCONVERTED. `to_date` is INCLUSIVE server-side
 * (`requests.py::_within_dates` rejects only `created_at[:10] > to_date`), so
 * the chosen day must reach the API verbatim — the deleted `isoDayRange`
 * helper's half-open +1-day expansion would silently widen every range.
 *
 * The two bounds are INDEPENDENTLY optional: each is `str | None` on the
 * router, so a one-sided range is a valid query and is forwarded as given.
 */
/**
 * Who is reading the URL. `requester=` is honored by the API only for a caller
 * who sees everyone's rows (an admin, or a console `requests` viewer) and
 * discarded for everyone else (routers/requests.py `list_requests`,
 * routers/grants.py `list_grants`), so it is parsed out of the URL unless the
 * viewer `seesAll`.
 *
 * Optional, and its absence means own-rows only: identity arrives from a separate
 * `useMe()` query, so it is undefined on the first render of every page load.
 * Failing closed there means a pending identity behaves exactly like a
 * non-admin -- the filter is dropped, the query key is the non-admin one, and
 * resolving to one who sees all re-derives it with the param restored. Failing
 * OPEN would instead mint an admin-shaped query key for one render on every
 * page load and refetch on settle.
 */
export type Viewer = { seesAll?: boolean; providers?: readonly string[] };

export function filtersFromSearchParams(
  params: URLSearchParams,
  viewer: Viewer = {},
): RequestFilters {
  const filters: RequestFilters = {};

  const status = params.get("status");
  if (status && (STATUSES as readonly string[]).includes(status)) {
    filters.status = status as RequestStatus;
  }

  const provider = params.get("provider");
  if (provider && (viewer.providers ?? LEGACY_PROVIDER_IDS).includes(provider)) {
    filters.provider = provider as Provider;
  }

  // See `Viewer`. Anyone else's value is dropped rather than
  // forwarded-and-ignored, so the query key matches the visible controls.
  const requester = params.get("requester");
  if (requester && viewer.seesAll) filters.requester = requester;

  const account = params.get("account");
  if (account) filters.account = account;

  const fromDate = params.get("from_date");
  if (fromDate && DAY_PATTERN.test(fromDate)) filters.from_date = fromDate;

  const toDate = params.get("to_date");
  if (toDate && DAY_PATTERN.test(toDate)) filters.to_date = toDate;

  return filters;
}

/**
 * Read the Explorer's filters out of the URL.
 *
 * A SIBLING of `filtersFromSearchParams`, not a subset of it: `/v1/grants`
 * accepts `active, provider, requester, account, limit, next_token` and NOTHING
 * else. Passing a request-only key (`status`, `from_date`, `to_date`) would be
 * a 422 from FastAPI, so they are dropped here even when they share the URL.
 *
 * It lives in this module rather than in ExplorerPage.tsx because the pieces it
 * needs — `PROVIDERS`, and the validate-before-forwarding discipline — are
 * module-private here; a page-local copy would drift from the request reader
 * the first time the provider vocabulary changes.
 *
 * `active` is hard-coded true and is NOT readable from the URL: `active=false`
 * is `422 unsupported_filter` (the router's message prescribes `/v1/requests`
 * with a status filter for historical grants), so a hand-edited URL must not be
 * able to mint a request the API is guaranteed to refuse.
 */
export function grantFiltersFromSearchParams(
  params: URLSearchParams,
  viewer: Viewer = {},
): GrantFilters {
  const filters: GrantFilters = { active: true };

  const provider = params.get("provider");
  if (provider && (viewer.providers ?? LEGACY_PROVIDER_IDS).includes(provider)) {
    filters.provider = provider as Provider;
  }

  // See `Viewer`. Anyone else's value is dropped rather than
  // forwarded-and-ignored, so the query key matches the visible controls.
  const requester = params.get("requester");
  if (requester && viewer.seesAll) filters.requester = requester;

  const account = params.get("account");
  if (account) filters.account = account;

  return filters;
}

/**
 * The audit action vocabulary the console offers — every entry of
 * `src/core/audit.py::ACTIONS`.
 *
 * The router rejects an unknown `action` with `422 invalid_filter`, so the
 * dropdown must offer exactly these and nothing else. Declared in ORDER of the
 * lifecycle rather than alphabetically: a reader scanning the list is looking
 * for a stage, not a letter.
 */
const AUDIT_ACTIONS: readonly string[] = [
  "request.created",
  "request.create_failed",
  "request.duplicate_refused",
  "request.eligibility_denied",
  "request.replaced",
  "request.approved",
  "request.approve_failed",
  "request.approve_blocked",
  "request.auto_approved",
  "request.denied",
  "request.deny_failed",
  "grant.created",
  "grant.revoked",
  "grant.revoke_failed",
  "grant.expired",
  "grant.expire_failed",
  "agent.request.created",
  "agent.request.create_failed",
  "agent.request.deduped",
  "agent.request.rate_limited",
  "agent.request.rate_limit_degraded",
  "agent.request.timeout",
  "agent.owner.approved",
  "agent.owner.denied",
  "agent.admin.approved",
  "agent.admin.denied",
  "sync.requested",
  "sync.completed",
  "sync.failed",
  "sandbox.lease_requested",
  "sandbox.lease_refused",
  "sandbox.lease_activated",
  "sandbox.lease_extension_requested",
  "sandbox.lease_extended",
  "sandbox.lease_extend_failed",
  "sandbox.lease_frozen",
  "sandbox.lease_unfrozen",
  "sandbox.lease_ended",
  "sandbox.lease_failed",
  "sandbox.grants_swept",
  "sandbox.grant_retired_local",
  "sandbox.stale_processing_failed",
  "sandbox.lease_operator_resolved",
  "config.identity_changed",
  "config.auto_approve_changed",
  "console_roles.updated",
  "api_key.created",
  "api_key.revoked",
  "ruleset.updated",
  "policy.created",
  "policy.updated",
  "policy.deleted",
  "workflow.created",
  "workflow.updated",
  "workflow.deleted",
  "scim.user_provisioned",
  "scim.user_updated",
  "scim.user_deactivated",
  "scim.user_deleted",
  "scim.group_created",
  "scim.group_updated",
  "scim.group_member_added",
  "scim.group_member_removed",
  "scim.group_deleted",
  "scim.token_created",
  "scim.token_revoked",
];

/** `src/core/audit.py::ACTOR_TYPES`. */
const AUDIT_ACTOR_TYPES: readonly string[] = ["user", "system", "api_key", "scim", "oauth_user"];

/**
 * Action options for the audit filter select.
 *
 * Labels come from `humanizeAction`, which is the SINGLE definition of the
 * wire-to-display mapping (exported from `components/AuditTimeline`) and is
 * already covered by its own nine-way test. A literal label table here would be
 * a second source of truth that drifts the first time the timeline's copy
 * changes — the dropdown would then say one thing and the rows another for the
 * same action.
 */
export const AUDIT_ACTION_OPTIONS: Array<{ value: string; label: string }> = AUDIT_ACTIONS.map(
  (action) => ({ value: action, label: humanizeAction(action) }),
);

/** "api_key" → "API key". */
export const ACTOR_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "user", label: "User" },
  { value: "system", label: "System" },
  { value: "api_key", label: "API key" },
  { value: "scim", label: "SCIM" },
  { value: "oauth_user", label: "OAuth user" },
];

/**
 * Read the Audit page's filters out of the URL.
 *
 * A SIBLING of the two readers above, and the only one whose dates are
 * MANDATORY: `/v1/audit` declares `from_date`/`to_date` as `Query(...)`, so
 * omitting either is a 422 from FastAPI before any handler code runs. The
 * caller therefore supplies a fallback range (`lastNDays(7)`) and this function
 * takes it as an argument rather than inventing one — the page owns the "write
 * the default into the URL" side effect, and a reader that silently substituted
 * a different range than the one in the address bar would make the view
 * unshareable.
 *
 * `action` and `actor_type` are validated against the shipped vocabularies for
 * the same reason `provider` is: a hand-edited or stale URL must not be able to
 * mint a request the API is guaranteed to refuse with `422 invalid_filter`.
 */
export function auditFiltersFromSearchParams(
  params: URLSearchParams,
  fallback: { from_date: string; to_date: string },
  providers: readonly string[] = LEGACY_PROVIDER_IDS,
): AuditFilters {
  const fromDate = params.get("from_date");
  const toDate = params.get("to_date");

  const filters: AuditFilters = {
    from_date: fromDate && DAY_PATTERN.test(fromDate) ? fromDate : fallback.from_date,
    to_date: toDate && DAY_PATTERN.test(toDate) ? toDate : fallback.to_date,
  };

  const actor = params.get("actor");
  if (actor) filters.actor = actor;

  const action = params.get("action");
  if (action && AUDIT_ACTIONS.includes(action)) filters.action = action;

  const actorType = params.get("actor_type");
  if (actorType && AUDIT_ACTOR_TYPES.includes(actorType)) filters.actor_type = actorType;

  const provider = params.get("provider");
  if (provider && providers.includes(provider)) {
    filters.provider = provider as Provider;
  }

  return filters;
}

/** The audit range cap: `MAX_DATE_RANGE_DAYS = 31` in `routers/audit.py`. */
export const MAX_AUDIT_RANGE_DAYS = 31;

/**
 * Why a range cannot be queried, or null when it can.
 *
 * This exists so the page never fires a request that is GUARANTEED to come back
 * `422 invalid_date_range`. Surfacing the server's refusal afterwards costs a
 * round trip to tell the user something wholly derivable from two day strings
 * already in hand.
 *
 * The span is INCLUSIVE OF BOTH ENDS, exactly as the router computes it
 * (`span = (end - start).days + 1`, rejected when `span > 31`): 2026-01-01 to
 * 2026-01-31 is 31 days and is LEGAL; one day wider is not. Writing this as a
 * bare difference would be off by one and would reject a legal maximum range.
 */
export function auditRangeError(from_date: string, to_date: string): string | null {
  const from = Date.parse(`${from_date}T00:00:00Z`);
  const to = Date.parse(`${to_date}T00:00:00Z`);
  // A shape the router's own regex would refuse; treated as unqueryable rather
  // than forwarded. `DAY_PATTERN` already guards the URL path into here, so this
  // is reachable only from a control that produced a non-date value.
  if (Number.isNaN(from) || Number.isNaN(to)) {
    return "Enter both dates as YYYY-MM-DD.";
  }
  if (to < from) {
    return "The end date is before the start date. Choose an end date on or after the start date.";
  }
  const span = Math.round((to - from) / 86_400_000) + 1;
  if (span > MAX_AUDIT_RANGE_DAYS) {
    return `The audit log can be queried ${MAX_AUDIT_RANGE_DAYS} days at a time; this range covers ${span}. Choose a narrower range.`;
  }
  return null;
}

/**
 * Serialize filters back to a URL, dropping empty values so an untouched
 * control never leaves a dangling `?status=` in the address bar.
 */
export function searchParamsFromFilters(
  filters: Record<string, string | undefined>,
): URLSearchParams {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value) params.set(key, value);
  }
  return params;
}

// web/src/api/types.ts
//
// The TypeScript projection of the SHIPPED Phase 3a API (`src/api/schemas.py`).
// Field names are the WIRE names, snake_case and unaltered — every later task
// imports these exact identifiers, and renaming one here to a friendlier
// camelCase would put a translation layer between the UI and the contract that
// nothing else enforces.
//
// Where the plan's "Assumed API Contract" and the shipped source disagreed, the
// source won. See task-4-report.md for the field-by-field provenance table.

export type Provider = string;
export const KNOWN_PROVIDERS = {
  aws: "aws",
  awsGov: "aws-gov",
  tencent: "tencent",
  alicloud: "alicloud",
  github: "github",
} as const;

export interface ProviderInfo {
  group?: string | null;
  group_label?: string | null;
  id: string;
  display_name: string;
  family: string;
}

/**
 * What the `account_id` COMPATIBILITY SLOT actually holds on a given row.
 *
 * `schemas.py::_target_kind` derives this server-side: "repository" for a
 * github row, "account" for everything else, with a stored value winning when
 * present (a later provider may need a third word). It is `string`, not a
 * closed union, for exactly that reason — `_target_kind`'s own docstring says
 * the stored value wins because it "may need a third word this function
 * cannot guess", so pinning a union here would make a server-side addition a
 * client type error.
 *
 * The slot reuse is what keeps every existing list rendering working
 * unchanged; this field is what stops that reuse being a LIE. Design section
 * 2: "do not pretend repositories are AWS accounts in user-facing labels".
 */
export type TargetKind = string;

/**
 * The GitHub authority's lifecycle, projected into the public vocabulary by
 * `src/github_jit/projection.py::_PUBLIC_STATUS`.
 *
 * Every member is already a `RequestStatus` — the projection deliberately
 * maps into the EXISTING vocabulary rather than extending it, which is why
 * the read screens need no new status handling. Two mappings are the reason
 * the module exists and must not be "simplified":
 *
 * - GRANT_PENDING → `grant_pending`, NEVER `granted`. The provider call is
 *   in flight; saying "granted" tells the requester access is live when the
 *   call may have failed.
 * - REVOCATION_PENDING → `revoking`, NEVER `expired`. Cleanup in flight is
 *   not proof cleanup happened (design section 7: a 204 is insufficient
 *   proof of effective removal).
 *
 * `revoking` is the ONE member not in `RequestStatus`, because the general
 * request vocabulary has no word for it.
 */
export type GitHubPublicStatus =
  | "pending"
  | "approved"
  | "grant_pending"
  | "granted"
  | "revoking"
  | "expired"
  | "revoked"
  | "denied"
  | "failed";

/**
 * The public statuses that mean "this access is LIVE RIGHT NOW", mirroring
 * `projection.ACTIVE_PUBLIC_STATUSES`.
 *
 * A SET rather than an `=== "granted"` check because the question callers ask
 * is "is this status active?", and the set stays correct if the authority
 * ever distinguishes two live shapes.
 *
 * NOT SUFFICIENT ON ITS OWN to claim access exists — see `isVerifiedLive`.
 */
export const ACTIVE_PUBLIC_STATUSES: ReadonlySet<string> = new Set<string>(["granted"]);

/**
 * The baseline tri-state: the user's EXISTING DIRECT permission before any
 * temporary grant.
 *
 * **THIS IS A TRI-STATE AND FLATTENING IT TO A BOOLEAN IS THE BUG.**
 * `DirectBaseline.direct_role` RAISES `ValueError("baseline_unresolved")` on
 * UNKNOWN rather than returning `None`, precisely so a consumer cannot
 * mistake "not established" for "no access". `projection.BaselineDisplay`
 * preserves that with `known` AND a `label`, and this type preserves it
 * again:
 *
 * - `present` — a direct role was proven to exist.
 * - `absent`  — proven to NOT exist.
 * - `unknown` — NOT ESTABLISHED. **Rendering this as "no access" is a
 *   defect, not a display choice.** `absent` and `unknown` must never render
 *   identically; an empty role string is byte-identical to a known absence,
 *   which is the exact collapse the tri-state exists to prevent.
 */
export type BaselineState = "present" | "absent" | "unknown";

/**
 * A GitHub access projection, mirroring
 * `projection.GitHubAccessProjection`.
 *
 * `verified` is THE SECURITY-BEARING FIELD and `status` is for display. They
 * are separate because the public vocabulary cannot express "pending
 * verification", and this type must not force every screen to re-derive that
 * distinction. Use `isVerifiedLive`, never a bare status comparison.
 */
export interface GitHubAccessProjection {
  entitlement_key: string;
  provider: "github";
  /** The COMPATIBILITY SLOT — carries the repository id on a github row. */
  account_id: string;
  /** The same value under its true name, so nothing must infer it from context. */
  repository_id: string;
  role: string;
  status: GitHubPublicStatus;
  verified: boolean;
  manual_review: boolean;
  expires_at: string | null;
}

/**
 * Whether a projection represents access that is ACTUALLY LIVE.
 *
 * **BOTH CONJUNCTS ARE REQUIRED**, mirroring
 * `projection_from_operation`'s `verified` computation
 * (`state is ACTIVE and outcome is OBSERVED_SUCCESS`). A `grant_pending` row
 * with `verified: true` is not live, and neither is a `granted` row with
 * `verified: false` — the second is the dangerous one, because its status
 * string alone reads as success.
 *
 * The conjunction is deliberate even though the server already forbids the
 * impossible combination at construction: a claim that access is live is
 * exactly the claim that should not depend on a validator elsewhere having
 * run.
 */
export function isVerifiedLive(projection: {
  status: string;
  verified: boolean;
}): boolean {
  return projection.verified && ACTIVE_PUBLIC_STATUSES.has(projection.status);
}

/**
 * Request lifecycle statuses — ALL ELEVEN of them.
 *
 * This is the exact `Literal` allowlist `routers/requests.py` declares for its
 * `?status=` query parameter, so a value outside this union is a 422 from
 * FastAPI rather than a query. It is also `FAN_STATUSES`, the set the listing
 * fans out over when no status filter is given.
 *
 * The four in-flight statuses (`initializing`, `processing`, `grant_pending`,
 * `finalizing`) are easy to forget — the reconciliation doc omits them — but
 * `RequestSummary.status` is a bare `str` fed straight from that fan-out, so
 * rows carrying them DO reach the client. Any status→label/badge map must be
 * exhaustive over all eleven or it will render a blank cell on live data.
 *
 * Grants reuse this same vocabulary: there is no separate
 * active/expired/revoked grant status set.
 */
export type RequestStatus =
  | "pending"
  | "initializing"
  | "processing"
  | "approved"
  | "grant_pending"
  | "finalizing"
  | "granted"
  | "denied"
  | "expired"
  | "revoked"
  | "failed";

/**
 * The statuses in which a request has NOT yet settled — the set an auto-poll loop
 * (Not "statuses it can move out of": an `approved` request later becomes
 * `expired` or `revoked`. What matters here is that its provisioning outcome
 * is already known, so there is nothing for a poll to learn.)
 * (Feature 3) must keep firing while any loaded row is one of these.
 *
 * `granted` belongs here even though it reads like a finished state:
 * `src/core/requests.py` sets it when the provider SDK reports access
 * created, before reconciliation has confirmed Identity Center actually
 * finished provisioning — `src/core/approvals.py` (approvals.py:1613-1638,
 * requests.py:102-105) treats `approved` as the TERMINAL success write and
 * `granted` as an INTERMEDIATE step on the way there. An operator watching a
 * `granted` row is watching a request that can still fail or keep moving, not
 * one that is done. `StatusChip` groups `approved` and `granted` under the
 * same "live" tone for display purposes only — that grouping is NOT a
 * terminality signal, and this set exists precisely because chip tone alone
 * would get the answer backwards for `granted`.
 */
export const NON_TERMINAL_STATUSES: ReadonlySet<RequestStatus> = new Set<RequestStatus>([
  "pending",
  "initializing",
  "processing",
  "grant_pending",
  "finalizing",
  "granted",
]);

/**
 * Every list endpoint returns this envelope (`schemas.py` *ListResponse).
 *
 * CRITICAL: an empty `items` array is NOT the end of the results. Every
 * router's `_LIST_DESCRIPTION` states this outright — authorization and filters
 * are applied AFTER each page is read from DynamoDB, so a page can legitimately
 * return `items: []` while carrying a non-null `next_token` and later pages
 * still hold rows. `routers/requests.py` documents a real case: a user owning
 * one row in an 81-row table saw five consecutive empty pages, each with a
 * non-null token, before their row appeared.
 *
 * Terminate on `next_token === null`, NEVER on `items.length === 0`.
 */
export interface Page<T> {
  items: T[];
  next_token: string | null;
}

/**
 * `schemas.py` RequestSummary.
 *
 * Note the wire names against the plan's guesses: `requester` (not
 * `requester_email`), `resolved_at` (not `decided_at`), `approver` (not
 * `approver_email`). `granted_at` and `denial_reason` exist. `account_name` is
 * NULLABLE — guard it before calling string methods on it.
 *
 * There is deliberately no `principal` field: `provider_principal_id` exists on
 * the underlying model, and `schemas.py`'s docstring names provider principal
 * ids as exactly what its allowlist keeps off the API surface.
 */
export interface RequestRecord {
  request_id: string;
  requester: string;
  provider: string;
  account_id: string;
  account_name: string | null;
  role: string;
  status: RequestStatus;
  justification: string;
  source: string;
  created_at: string;
  approver: string | null;
  resolved_at: string | null;
  granted_at: string | null;
  expires_at: string | null;
  denial_reason: string | null;
  /**
   * Task 12: what the requester asked for and what the decision granted, so a
   * capped requester can see 12 -> 4 (`schemas.py::RequestSummary`, verified
   * against source rather than the plan -- see Ruling 27 of this phase's
   * ledger for why that check matters). Both optional server-side and both
   * absent on any pre-Task-1 row; `RequestDetailPage` guards accordingly.
   */
  requested_duration_hours?: number | null;
  approved_duration_hours?: number | null;
  /**
   * Task 23: what the `account_id` slot above actually holds, and its human
   * name. Both ADDITIVE and both Optional — every row written before this
   * branch carries neither, and `_target_kind` derives the kind from the
   * provider for exactly those legacy rows.
   *
   * `authority_intent_id` is deliberately absent, matching `schemas.py`:
   * publishing an authority-owned id on a public read surface invites a
   * client to treat it as something it can act on.
   */
  target_kind?: TargetKind | null;
  target_label?: string | null;
}

/**
 * `schemas.py` GrantSummary. A grant is NOT a separate entity with its own id —
 * it is a projection of a request, keyed on `request_id`. There is no
 * `grant_id`, no `user_email`, no `revoked_at`/`revoked_by`, and its `status`
 * is a `RequestStatus`.
 */
export interface Grant {
  request_id: string;
  requester: string;
  provider: string;
  account_id: string;
  account_name: string | null;
  role: string;
  status: RequestStatus;
  granted_at: string | null;
  expires_at: string | null;
  source: string;
  /** Same additive compatibility-slot labelling as `RequestRecord`. */
  target_kind?: TargetKind | null;
  target_label?: string | null;
}

/** `schemas.py` AuditEvent. `provider`, `request_id` and `details` are nullable. */
export interface AuditEvent {
  event_id: string;
  timestamp: string;
  actor: string;
  actor_type: string;
  action: string;
  provider: string | null;
  request_id: string | null;
  details: Record<string, unknown> | null;
}

/** `schemas.py` RequestDetail — the timeline is `audit_timeline`, not `audit`. */
export interface RequestDetail {
  request: RequestRecord;
  audit_timeline: AuditEvent[];
}

/** `schemas.py` AccountSummary — `label` is the preformatted picker label. */
export interface Account {
  account_id: string;
  account_name: string;
  provider: string;
  label: string;
  /**
   * Set only for an AWS account that is currently leased as a sandbox.
   * `holder_email` is null for callers who are not first-party signed-in people.
   * The server sends an explicit `null` on every ordinary account, so test
   * `account.sandbox != null` (or truthiness), never `!== undefined`.
   */
  sandbox?: { holder_email: string | null; expires_at: string } | null;
}

/** `schemas.py` RoleSummary. */
export interface Role {
  name: string;
  provider: string;
  time_limited: boolean;
  duration_hours: number | null;
}

/**
 * An area a console role can grant (`src/security/console_permissions.py`): the
 * four Settings areas, then the four admin pages.
 */
export type SettingsArea = "api_keys" | "rules" | "scim_tokens" | "account_sync";
export type ConsoleArea =
  | SettingsArea
  | "audit"
  | "workflows"
  | "requests"
  | "sandboxes";
export type ConsoleLevel = "none" | "read" | "edit";

/** `schemas.py` Identity — three fields; `claims` is deliberately withheld. */
export interface Me {
  email: string;
  actor_type: string;
  is_admin: boolean;
  /**
   * `routers/meta.py`: `accepting` is the lane's flag; `visible` is `accepting`,
   * or the caller holds a visible lease, or the caller is an admin with the
   * sandbox service wired. Absent on a server that predates the sandbox lane.
   */
  sandbox?: { visible: boolean; accepting: boolean };
  /**
   * Area -> level. Every area is present and a full admin is `edit` everywhere.
   * Absent on a server that predates console roles, and an older server omits
   * the page areas, so read it through `levelFor`, never directly.
   */
  permissions?: Partial<Record<ConsoleArea, ConsoleLevel>>;
}

/** `GET/PUT /v1/console-roles` role. A role grants only `read` or `edit`. */
export interface ConsoleRole {
  id: string;
  name: string;
  description: string;
  permissions: Partial<Record<ConsoleArea, "read" | "edit">>;
  members: string[];
}

/** `GET/PUT /v1/console-roles` response. `version` is 0 when no document is stored. */
export interface ConsoleRolesDocument {
  roles: ConsoleRole[];
  version: number;
  areas: { key: ConsoleArea; levels: ConsoleLevel[]; admin_equivalent_level: ConsoleLevel | null }[];
  full_admins: string[];
}

/**
 * `routers/api_keys.py` ApiKeyRecord — `GET /v1/api-keys` items. `last_used` is
 * omitted by the boundary when a key has never been used (null is tolerated
 * too); `revoked` is a bool, not a status string. Expiry is derived, never
 * stored as a status: every key expires 90 days after creation (`expires_at`),
 * and a record with no `expires_at` is treated as expired (fail closed).
 */
export interface ApiKey {
  key_id: string;
  owner_email: string;
  scopes: string[];
  created_at: string;
  last_used?: string | null;
  /** ISO timestamp the key stops authenticating; absent means expired. */
  expires_at?: string | null;
  revoked: boolean;
  /** Who minted the key; absent on a server that predates console roles. */
  created_by?: string | null;
}

/**
 * `routers/api_keys.py` ApiKeyCreateResponse — the ONLY response that ever
 * carries `api_key` (the `cab_...` plaintext secret). It is never returned
 * again by any other endpoint, including `GET /v1/api-keys` (whose
 * `ApiKeyRecord` above declares no such field) — the server enforces this by
 * construction, and the UI must treat it as a once-only value on its side too.
 */
export interface ApiKeyCreated {
  key_id: string;
  owner_email: string;
  scopes: string[];
  created_at: string;
  expires_at?: string | null;
  api_key: string;
}

// The per-permission access-control types (routers/policies.py's summary,
// group-join, and write-request shapes) and the deny-by-default posture type
// (routers/config.py's posture response) lived here. Task 6 (the ordered
// ruleset replacing the whole per-permission model) deleted BOTH backend
// routes outright — neither the per-permission list endpoint nor the
// posture endpoint exist server-side any more; the ordered ruleset
// (`Rule`/`RuleWrite`/`Ruleset`/`RulesetWrite` below) is the only engine.
// Task 10 deletes these client-side leftovers in the same commit that
// deletes the UI (the per-permission policy table and its dialog) that was
// their only consumer — keeping them would have meant simulating and typing
// a route the server can no longer serve.

/**
 * `routers/rules.py` RuleWrite.action / RulesetWrite.default_action are
 * `Literal["allow", "require_approval", "deny"]` / `Literal["allow", "deny"]`
 * server-side on the WRITE models; the READ models (`RuleRead.action`,
 * `RulesetRead.default_action`) are declared as bare `str` in
 * `routers/rules.py` but are populated exclusively from those same writes (or
 * from `_read_model`'s own `"deny"` literal default), so narrowing them to
 * the write-side unions here is safe and mirrors `WorkflowAction.auto_approve`
 * pinning a literal narrower than its server-side `bool`.
 */
export type RuleAction = "allow" | "require_approval" | "deny";

/**
 * `routers/rules.py` PrincipalGroupRead — one entry of a rule's
 * `principal.groups`, ALREADY JOINED against the live SCIM directory by the
 * server (`_live_group_names`), the same join-shape the deleted per-permission
 * access model used for its own group references.
 *
 * `display_name` is `null` and `exists` is `false` for a DANGLING reference —
 * a group id the IdP no longer pushes.
 */
export interface RulePrincipalGroup {
  scim_id: string;
  display_name: string | null;
  exists: boolean;
}

/**
 * `routers/rules.py` PrincipalRead. `everyone` is never null (defaults to
 * `False` server-side via `principal.get("everyone") is True`) — a plain
 * boolean, never a tri-state.
 */
export interface RulePrincipal {
  everyone: boolean;
  groups: RulePrincipalGroup[];
  users: string[];
}

/**
 * `routers/rules.py` RuleRead — one row of the ordered ruleset. Order in
 * `Ruleset.rules` IS precedence (first match wins), same convention as
 * `Workflow`'s `priority`-ordered list, except here the array position
 * itself carries the order rather than a separate numeric field.
 */
export interface Rule {
  rule_id: string;
  description: string | null;
  providers: string[];
  accounts: string[];
  permissions: string[];
  principal: RulePrincipal;
  action: RuleAction;
  enabled: boolean;
  created_at: string | null;
  updated_at: string | null;
  updated_by: string | null;
  /**
   * `routers/rules.py` RuleRead.agent_initiated — a TRI-STATE field, not a
   * boolean. `null`/absent means the rule matches BOTH human- and
   * agent-initiated requests (`src/core/policies.py::evaluate_ruleset`);
   * `true`/`false` restrict it to exactly one. There is currently no console
   * UI to author or change this value — it exists on this type ONLY so a
   * rule that already carries it (e.g. the `agent-admin-deny` rule)
   * round-trips through an unrelated console edit unchanged. Optional
   * (`?`), not `| null`-only, so a fixture/response omitting the key
   * entirely still type-checks as "absent" without forcing every caller to
   * write `agent_initiated: null` explicitly.
   */
  agent_initiated?: boolean | null;
  azure_max_hours?: number | null;
}

/**
 * `routers/rules.py` RulesetRead — the `GET /v1/rules` response, and the
 * `PUT /v1/rules` response echoing the just-written document back.
 *
 * `version` is the OPTIMISTIC-CONCURRENCY token: `useSaveRuleset` must send
 * back the exact `version` this read returned, and the server 409s
 * (`code: "conflict"`) if it has changed underneath the caller. `version: 0`
 * is not just "the first version" — `replace_ruleset` treats
 * `expected_version=0` as `None`, i.e. "create", which is also what a
 * pre-migration / fresh-deployment GET returns (no document exists yet).
 */
export interface Ruleset {
  version: number;
  default_action: "allow" | "deny";
  rules: Rule[];
  updated_at: string | null;
  updated_by: string | null;
}

/**
 * `routers/rules.py` PrincipalWrite — the WRITE shape of `RulePrincipal`:
 * `groups` is a list of plain `scim_id` strings (never display names — the
 * server's `SCIM_ID_PATTERN` validator 422s a name-shaped entry), not the
 * joined `RulePrincipalGroup` objects the read side returns.
 */
export interface RuleWrite {
  rule_id: string | null;
  description: string | null;
  providers: string[];
  accounts: string[];
  permissions: string[];
  principal: { everyone: boolean; groups: string[]; users: string[] };
  action: RuleAction;
  enabled: boolean;
  /** Same tri-state contract as `Rule.agent_initiated` — see its docblock. */
  agent_initiated?: boolean | null;
  azure_max_hours?: number | null;
}

/**
 * `routers/rules.py` RulesetWrite — the `PUT /v1/rules` body. A FULL REPLACE
 * of the whole ordered document, not a per-rule patch (see rules.py's module
 * docstring: "only a whole-document conditional write can commit
 * add/edit/delete/reorder/posture atomically"). `rules` ARRAY ORDER is the
 * payload — it IS the new precedence — same discipline `reorderWorkflows`
 * documents for `workflow_ids`.
 */
export interface RulesetWrite {
  version: number;
  default_action: "allow" | "deny";
  rules: RuleWrite[];
}

/**
 * `routers/scim_admin.py` ScimGroupRecord — the `GET /v1/scim/groups` items.
 *
 * WHY THIS EXISTS (Task 16b). A policy stores `scim_id`s and displays NAMES.
 * Before this route the SPA could only learn a group's name from a policy that
 * already referenced it, so an admin could never author the FIRST policy for a
 * group. This is the live directory listing that closes that.
 *
 * `display_name` is nullable: a push that set only membership leaves it
 * absent, and such a group is real, selectable data.
 */
export interface ScimGroup {
  scim_id: string;
  display_name: string | null;
  member_count: number;
}

/**
 * `routers/accounts.py` AdminPermission — the `GET /v1/admin/permissions`
 * items.
 *
 * NOTE WHAT IS ABSENT: no `time_limited`/`duration_hours`. Those belong to an
 * `available_roles` entry, and a config-declared permission (the only kind
 * alicloud has) has neither — a default would report an absence of data as if
 * it were a fact. This is deliberately NOT the same type as `Role`: `Role`
 * comes from the ELIGIBILITY-FILTERED `GET /v1/roles` (a request picker), this
 * comes from the UNFILTERED admin catalog (a policy editor). Conflating them
 * is exactly how a permission becomes un-policyable the moment the admin
 * themselves is ineligible for it.
 */
export interface AdminPermission {
  provider: string;
  name: string;
}

/**
 * `routers/scim_admin.py` ScimTokenRecord — the `GET /v1/scim-tokens` items.
 *
 * NOTE WHAT IS ABSENT: there is no secret field of any kind. The model is an
 * explicit allowlist server-side rather than a passthrough of the stored row,
 * so a leaky record cannot serialize its way out through GET. `last_used` is
 * recorded by the boundary at most hourly on authenticated SCIM requests, so
 * it can lag real use by up to an hour; `null` means never used.
 */
export interface ScimToken {
  token_id: string;
  created_at: string;
  created_by: string;
  revoked: boolean;
  last_used: string | null;
  revoked_at: string | null;
}

/**
 * `routers/scim_admin.py` ScimTokenCreateResponse — the ONLY response that ever
 * carries `scim_token` (the `scim_...` plaintext). It is not persisted, not
 * logged, and no other route can return it: `ScimToken` above declares no such
 * field, so `GET /v1/scim-tokens` cannot re-serve it even in principle. The UI
 * must uphold the same "once" on its side — see ScimProvisioningSection's
 * copy-once panel.
 */
export interface ScimTokenCreated {
  token_id: string;
  created_at: string;
  scim_token: string;
}

/**
 * `routers/scim_admin.py` ScimHealth.
 *
 * `scim_base_url` is derived from the request's own origin server-side (so it
 * cannot drift from the URL the app is served on) and carries NO TRAILING
 * SLASH — a verified JumpCloud connector failure mode. It is the value an
 * admin copies verbatim into the connector, so never append to it.
 *
 * `last_push_at` is derived from the most recent `scim.*` audit event rather
 * than a per-request write, and is `null` until the IdP has pushed anything.
 */
export interface ScimHealth {
  user_count: number;
  active_user_count: number;
  group_count: number;
  last_push_at: string | null;
  scim_base_url: string;
  has_active_token: boolean;
}

/**
 * `POST /v1/admin/account-sync` 202 body. `cooldown_until` is the earliest
 * moment the next sync may be requested.
 */
export interface AccountSyncQueued {
  status: "queued";
  requested_at: string;
  cooldown_until: string;
}

/** One provider's most recent sync outcome, as reported by `GET /v1/admin/account-sync`. */
export interface AccountSyncProviderStatus {
  provider: Provider;
  display_name: string;
  status: "completed" | "failed";
  at: string;
  details: Record<string, unknown>;
}

/** `GET /v1/admin/account-sync` body. */
export interface AccountSyncStatus {
  last_requested: { at: string; by: string } | null;
  cooldown_until: string | null;
  providers: AccountSyncProviderStatus[];
}

/**
 * `routers/workflows.py` WorkflowConditions — the edge half of the double
 * validation whose authoritative half is `core.workflows.put_workflow`
 * (`_validate_conditions`). Every key is optional; the router additionally
 * requires at least one non-empty condition (a hollow rule is a 422 before
 * core is ever reached).
 */
export interface WorkflowConditions {
  requester_group_ids?: string[];
  providers_in?: string[];
  providers_not_in?: string[];
  account_ids_in?: string[];
  account_ids_not_in?: string[];
  permissions_in?: string[];
  requested_duration_gte?: number;
  requested_duration_lte?: number;
}

/**
 * `routers/workflows.py` WorkflowAction. `auto_approve` is always `true` in
 * v1 — the router's own validator rejects any other value — so the type
 * pins the literal rather than widening to `boolean`. `duration_hours` is the
 * OVERRIDE the rule applies; its absence means "grant the requester's own
 * requested duration unchanged" (rendered as "original duration" in the UI).
 */
export interface WorkflowAction {
  auto_approve: true;
  duration_hours?: number;
}

/**
 * `routers/workflows.py` WorkflowSummary — the `GET /v1/workflows` item shape.
 *
 * NOTE what the plan's own draft interface omitted: `created_by`. The router
 * returns it on every row (`_summary`), and Ruling 27 of this phase's ledger
 * records deriving this type from the SHIPPED router rather than transcribing
 * the plan's snippet, precisely because that omission would otherwise ship.
 *
 * `conditions`/`action` are typed as the structured interfaces above, not
 * bare `dict`/`Record<string, unknown>` — the router's own model declares
 * them as `dict` server-side (deliberately loose, since a rule is not
 * governed by fixed keys the way an entity model is), but every value this
 * endpoint actually emits conforms to the shapes above.
 */
export interface Workflow {
  workflow_id: string;
  name: string;
  description: string | null;
  enabled: boolean;
  priority: number;
  trigger: string;
  conditions: WorkflowConditions;
  action: WorkflowAction;
  created_by: string | null;
  created_at: string | null;
  updated_by: string | null;
  updated_at: string | null;
}

/**
 * `routers/workflows.py` WorkflowWriteRequest — the POST/PUT body. `enabled`
 * has a server-side default of `true`, but this client always sends an
 * explicit value: the enabled-toggle control sends the FULL rule on every
 * change (PUT is a replace, not a patch), so there is never a case where this
 * type's own default would matter.
 */
export interface WorkflowWrite {
  name: string;
  description?: string;
  enabled: boolean;
  priority: number;
  conditions: WorkflowConditions;
  action: WorkflowAction;
}

/**
 * The exact, closed scope vocabulary `src/api/scopes.py` / `require_scope`
 * recognize. `CreateApiKeyDialog` offers exactly these four as checkboxes,
 * labeled with the literal wire value — an unrecognized scope is `400
 * invalid_scope` server-side.
 */
export const API_KEY_SCOPES = [
  "requests:create",
  "requests:read",
  "approvals:write",
  "audit:read",
] as const;

export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

/**
 * `errors.py` error_body(). Every response also carries an `x-request-id`
 * HEADER holding the SAME value (`src/api/app.py`'s `_CorrelationIdApp`), which
 * `ApiError.fromResponse` reads as a fallback when the body is not JSON.
 */
export interface ApiErrorBody {
  code: string;
  message: string;
  request_id: string;
}

/**
 * The shipped error-code vocabulary, for reference by UI code that branches on
 * `ApiError.code`. Sources: `errors.py` ERROR_STATUS, `app.py`
 * HTTP_EXCEPTION_CODES, `auth.py`, `pagination.py`, and the routers.
 *
 * Note `invalid_next_token` (400) — NOT `invalid_token`, which does not exist.
 */
export const API_ERROR_CODES = [
  "unauthorized", // 401 — auth.py
  "not_authorized", // 403 — core NotAuthorized / app.py
  "self_approval", // 403 — core approvals: a role holder approving their own request
  "not_found", // 404 — core NotFound / app.py
  "method_not_allowed", // 405 — app.py
  "missing_idempotency_key", // 400 — routers/requests.py (Phase 4: POST /v1/requests)
  "invalid_state", // 409 — core
  "idempotency_conflict", // 409 — core
  "invalid_request", // 422 — errors.py validation handler
  "invalid_filter", // 422 — accounts.py / audit.py
  "invalid_date_range", // 422 — audit.py
  "unsupported_filter", // 422 — grants.py (active=false)
  "policy_violation", // 422 — core
  "invalid_next_token", // 400 — pagination.py and every list router
  "invalid_scope", // 400 — routers/api_keys.py (POST /v1/api-keys)
  "transient", // 503 — core
  "core_error", // 500 — core
  "internal_error", // 500 — errors.py unhandled handler
  "http_error", // app.py fallback for unmapped HTTPException statuses
] as const;

export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

/**
 * `GET /v1/github/identity` (`app_identity_boundary._web_github_identity`).
 *
 * `web_requests_enabled: false` and any non-2xx answer both mean "the console
 * cannot submit GitHub requests right now"; the dialog then keeps its
 * presentation-only panel.
 */
export interface GitHubIdentityOrganization {
  organization_id: string;
  organization_login: string;
  github_login: string | null;
  github_user_id: string | null;
  /** A stable machine code, set exactly when `github_login` is null. */
  unresolved_reason: string | null;
}

export interface GitHubIdentity {
  web_requests_enabled: boolean;
  /** Present, and true, only while team requests are on for this person. */
  teams_enabled?: boolean;
  organizations: GitHubIdentityOrganization[];
}

/** One row of `GET /v1/github/repositories` (`web_github.repository_payload`). */
export interface GitHubRepository {
  repository_id: string;
  node_id: string;
  /** The catalog-verified `owner/name`. */
  name: string;
  organization_id: string;
  organization_login: string;
  private: boolean;
  archived: boolean;
  writable: boolean;
}

export interface GitHubRepositories {
  items: GitHubRepository[];
  generation: number | string;
  organization_id: string;
  published_at: string;
  /** Present only when more than one organization is configured. */
  organizations?: {
    organization_id: string;
    organization_login: string;
    generation: number | string;
    published_at: string;
  }[];
}

/** One row of `GET /v1/github/teams`. */
export interface GitHubTeam {
  team_id: string;
  name: string;
  slug: string;
  /** The end of the person's temporary membership in this team, when they have one. It may be past. */
  temporary_until: string | null;
}

export interface GitHubTeams {
  /** The only organization that takes team requests. */
  organization_id: string;
  teams: GitHubTeam[];
  published_at: string;
  /** The team duration policy; `null` or absent when it could not be read. */
  duration_limits?: { maximum_hours: number; default_hours: number } | null;
}

/** One row of `GET /v1/github/team-catalog`, for the rule editor. Blocked teams are included, hidden ones are not. */
export interface GitHubCatalogTeam {
  team_id: string;
  name: string;
  slug: string;
  blocked: boolean;
}

export interface GitHubTeamCatalog {
  teams: GitHubCatalogTeam[];
  published_at: string;
}

export type GitHubRole = "read" | "triage" | "write" | "maintain" | "admin";

export type GitHubGrantMode = "temporary" | "permanent";

/** `POST /v1/github/requests` body. The requester is the session's, never a field. */
export interface CreateGitHubRequestBody {
  organization_id: string;
  repository_id: string;
  role: GitHubRole;
  justification: string;
  /** The GitHub account the console displayed; the server refuses if it resolves differently now. */
  shown_github_user_id: string;
  shown_github_login: string;
  /** Omitted (never null) for the role default. */
  requested_duration_hours?: number;
}

/** `POST /v1/github/requests` body for a team. The server refuses any repository field in it. */
export interface CreateGitHubTeamRequestBody {
  organization_id: string;
  target_kind: "team";
  team_id: string;
  grant_mode: GitHubGrantMode;
  justification: string;
  shown_github_user_id: string;
  shown_github_login: string;
  /** Only for a temporary membership. */
  duration_hours?: number;
}

/** 201 on create, 200 on an idempotent replay. */
export type GitHubRequestCreated = GitHubRepositoryRequestCreated | GitHubTeamRequestCreated;

export interface GitHubRepositoryRequestCreated {
  /** The server omits it for a repository. */
  target_kind?: "repository";
  request_id: string;
  status: string;
  route: string;
  organization_id: string;
  organization_login: string | null;
  repository_id: string;
  repository_name: string | null;
  role: string;
  github_login: string | null;
  requested_duration_hours: number | null;
  approved_duration_hours: number | null;
  replayed: boolean;
}

export interface GitHubTeamRequestCreated {
  target_kind: "team";
  request_id: string;
  status: string;
  route: string;
  organization_id: string;
  organization_login: string | null;
  team_id: string;
  team_name: string | null;
  grant_mode: GitHubGrantMode;
  github_login: string | null;
  requested_duration_hours: number | null;
  approved_duration_hours: number | null;
  replayed: boolean;
}

/** One row of `GET /v1/github/requests`, told apart by `target_kind`. */
export type MyGitHubRequest = MyGitHubRepositoryRequest | MyGitHubTeamRequest;

/** A team membership row (`github_my_requests.MyTeamRequest`). */
export interface MyGitHubTeamRequest {
  target_kind: "team";
  request_id: string;
  organization_id: string;
  organization_login: string | null;
  team_id: string;
  team_name: string | null;
  grant_mode: GitHubGrantMode;
  status: string;
  status_reason: string | null;
  source: string;
  requested_at: string;
  requested_duration_hours: number | null;
  approved_duration_hours: number | null;
  /** Set only while a temporary membership is live. */
  expires_at: string | null;
}

/** A repository row (`github_my_requests.MyRequest`). */
export interface MyGitHubRepositoryRequest {
  target_kind?: "repository";
  request_id: string;
  organization_id: string;
  organization_login: string | null;
  repository_id: string;
  repository_name: string | null;
  role: string;
  status: string;
  status_reason: string | null;
  source: string;
  requested_at: string;
  requested_duration_hours: number;
  approved_duration_hours: number | null;
  expires_at: string | null;
}

export interface MyGitHubRequestsPage {
  requests: MyGitHubRequest[];
  count: number;
  truncated: boolean;
}

// web/src/mocks/data.ts
//
// Fixtures in the SHIPPED wire shape (`src/api/schemas.py`). Tasks 5-12 and 15
// render against these, so a field that drifts from the contract here becomes a
// fiction eight tasks build on. Every name below is the real one.
import type {
  Account,
  AccountSyncStatus,
  AdminPermission,
  ApiKey,
  AuditEvent,
  ConsoleArea,
  ConsoleLevel,
  ConsoleRolesDocument,
  Grant,
  Me,
  RequestRecord,
  Role,
  Ruleset,
  ScimGroup,
  ScimHealth,
  ScimToken,
  Workflow,
  GitHubTeamCatalog,
} from "../api/types";

// `sandbox` is off by default: the Sandbox section is hidden unless /v1/me says
// `visible`, so every existing page test keeps rendering exactly what it did.
export const ME_USER: Me = {
  email: "alex.lee@example.org",
  actor_type: "user",
  is_admin: false,
  sandbox: { visible: false, accepting: false },
};

export const ME_ADMIN: Me = {
  email: "admin@example.org",
  actor_type: "user",
  is_admin: true,
  sandbox: { visible: false, accepting: false },
};

/** A non-admin whose `/v1/me` reports the given per-area levels (omitted = none). */
export function meWithPermissions(p: Partial<Record<ConsoleArea, ConsoleLevel>>): Me {
  return {
    ...ME_USER,
    permissions: {
      api_keys: "none",
      rules: "none",
      scim_tokens: "none",
      account_sync: "none",
      audit: "none",
      workflows: "none",
      requests: "none",
      sandboxes: "none",
      ...p,
    },
  };
}

/** `GET /v1/workflows` fixture. */
export const WORKFLOWS: Workflow[] = [
  {
    workflow_id: "wf-mock-1",
    name: "Auto-approve read-only",
    description: null,
    enabled: true,
    priority: 10,
    trigger: "request.created",
    conditions: { permissions_in: ["ReadOnlyAccess"] },
    action: { auto_approve: true, duration_hours: 4 },
    created_by: "admin@example.com",
    created_at: "2026-08-01T00:00:00+00:00",
    updated_by: null,
    updated_at: null,
  },
];

/** `GET /v1/console-roles` fixture. `version: 4` so a test cannot pass on a hardcoded 0 or 1. */
export const CONSOLE_ROLES_DOC: ConsoleRolesDocument = {
  version: 4,
  roles: [
    {
      id: "role-key-admins",
      name: "Key admins",
      description: "Manage API keys",
      permissions: { api_keys: "edit", rules: "read" },
      members: ["keys@example.com"],
    },
  ],
  areas: [
    { key: "api_keys", levels: ["none", "read", "edit"], admin_equivalent_level: null },
    { key: "rules", levels: ["none", "read", "edit"], admin_equivalent_level: "edit" },
    { key: "scim_tokens", levels: ["none", "read", "edit"], admin_equivalent_level: "edit" },
    { key: "account_sync", levels: ["none", "read", "edit"], admin_equivalent_level: null },
    { key: "audit", levels: ["none", "read", "edit"], admin_equivalent_level: null },
    { key: "workflows", levels: ["none", "read", "edit"], admin_equivalent_level: "edit" },
    { key: "requests", levels: ["none", "read", "edit"], admin_equivalent_level: "edit" },
    { key: "sandboxes", levels: ["none", "read", "edit"], admin_equivalent_level: null },
  ],
  full_admins: ["admin@example.com"],
};

/** Sandbox lane open: visible and accepting new requests. */
export const ME_USER_SANDBOX: Me = { ...ME_USER, sandbox: { visible: true, accepting: true } };
export const ME_ADMIN_SANDBOX: Me = { ...ME_ADMIN, sandbox: { visible: true, accepting: true } };

/** Lane paused: still visible (a holder keeps their lease on screen), not accepting. */
export const ME_USER_SANDBOX_PAUSED: Me = {
  ...ME_USER,
  sandbox: { visible: true, accepting: false },
};

export const PROVIDERS = [
  { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
  { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
  { id: "aws", display_name: "AWS", family: "aws" },
  { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
];

export const REQUESTS: RequestRecord[] = [
  {
    request_id: "r-1001",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "ReadOnlyAccess",
    status: "pending",
    justification: "Investigating alert 44",
    source: "slack",
    created_at: "2026-08-07T09:15:00+00:00",
    approver: null,
    resolved_at: null,
    granted_at: null,
    expires_at: null,
    denial_reason: null,
  },
  {
    request_id: "r-1002",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "AdministratorAccess",
    status: "granted",
    justification: "Hotfix deploy",
    source: "web",
    created_at: "2026-08-07T11:00:00+00:00",
    approver: "admin@example.org",
    resolved_at: "2026-08-07T11:05:00+00:00",
    granted_at: "2026-08-07T11:05:30+00:00",
    expires_at: "2026-08-07T23:05:00+00:00",
    denial_reason: null,
  },
  {
    request_id: "r-1003",
    requester: "other@example.org",
    provider: "tencent",
    // account_name is NULLABLE in schemas.py. Keeping one null row here is
    // deliberate: it is what catches an unguarded `account_name.includes(...)`
    // or a table cell that renders "null".
    account_id: "200000000001",
    account_name: null,
    role: "AdminPermissions",
    status: "denied",
    justification: "Testing",
    source: "slack",
    created_at: "2026-08-06T08:00:00+00:00",
    approver: "admin@example.org",
    resolved_at: "2026-08-06T08:30:00+00:00",
    granted_at: null,
    expires_at: null,
    denial_reason: "Use the staging account for test traffic",
  },
  {
    request_id: "r-1004",
    requester: "alex.lee@example.org",
    provider: "alicloud",
    account_id: "ali-9001",
    account_name: "alicloud-dev",
    role: "ReadOnly",
    status: "expired",
    justification: "Cost review",
    source: "api",
    created_at: "2026-08-01T07:00:00+00:00",
    approver: "auto-approve",
    resolved_at: "2026-08-01T07:02:00+00:00",
    granted_at: "2026-08-01T07:02:30+00:00",
    expires_at: "2026-08-01T19:02:00+00:00",
    denial_reason: null,
  },
  {
    request_id: "r-1005",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "ReadOnlyAccess",
    status: "grant_pending",
    justification: "Latency investigation",
    source: "web",
    created_at: "2026-08-08T06:30:00+00:00",
    approver: "admin@example.org",
    resolved_at: "2026-08-08T06:31:00+00:00",
    granted_at: null,
    expires_at: null,
    denial_reason: null,
  },
];

/**
 * Grants are a projection of a request keyed on `request_id` — no `grant_id`,
 * no `user_email`, no `revoked_at`/`revoked_by` — and reuse the REQUEST status
 * vocabulary. `/v1/grants` lists only grants that may still confer live access,
 * so these mirror the requests in a live-ish state.
 */
export const GRANTS: Grant[] = [
  {
    request_id: "r-1002",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "AdministratorAccess",
    status: "granted",
    granted_at: "2026-08-07T11:05:30+00:00",
    expires_at: "2026-08-07T23:05:00+00:00",
    source: "web",
  },
  {
    request_id: "r-1005",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "ReadOnlyAccess",
    status: "grant_pending",
    granted_at: null,
    expires_at: null,
    source: "web",
  },
];

export const AUDIT: AuditEvent[] = [
  {
    event_id: "e-1",
    timestamp: "2026-08-07T11:00:00+00:00",
    actor: "alex.lee@example.org",
    actor_type: "user",
    action: "request.created",
    provider: "aws",
    request_id: "r-1002",
    details: { source: "web" },
  },
  {
    event_id: "e-2",
    timestamp: "2026-08-07T11:05:00+00:00",
    actor: "admin@example.org",
    actor_type: "user",
    action: "request.approved",
    provider: "aws",
    request_id: "r-1002",
    details: {},
  },
  {
    event_id: "e-3",
    timestamp: "2026-08-07T11:05:30+00:00",
    actor: "system",
    actor_type: "system",
    action: "grant.created",
    provider: "aws",
    request_id: "r-1002",
    details: { role: "AdministratorAccess" },
  },
  {
    event_id: "e-4",
    timestamp: "2026-08-06T08:30:00+00:00",
    actor: "admin@example.org",
    actor_type: "user",
    action: "request.denied",
    provider: "tencent",
    request_id: "r-1003",
    details: null,
  },
  {
    event_id: "e-5",
    timestamp: "2026-08-08T02:00:00+00:00",
    actor: "system",
    actor_type: "system",
    action: "sync.completed",
    // provider and request_id are both nullable on AuditEvent; a sync event
    // carries neither, which is what exercises the null path downstream.
    provider: null,
    request_id: null,
    details: { accounts: 292 },
  },
];

export const ACCOUNTS: Account[] = [
  {
    account_id: "123456789012",
    account_name: "demo-prod",
    provider: "aws",
    label: "demo-prod (123456789012)",
    sandbox: null,
  },
  {
    account_id: "200000000001",
    account_name: "tencent-staging",
    provider: "tencent",
    label: "tencent-staging (200000000001)",
    sandbox: null,
  },
  {
    account_id: "ali-9001",
    account_name: "alicloud-dev",
    provider: "alicloud",
    label: "alicloud-dev (ali-9001)",
    sandbox: null,
  },
  // A pool account currently leased as a sandbox: the only fixture carrying the object.
  {
    account_id: "111122223333",
    account_name: "sandbox-pool-007",
    provider: "aws",
    label: "sandbox-pool-007 (111122223333)",
    sandbox: { holder_email: "alex.lee@example.org", expires_at: "2026-10-27T09:03:00+00:00" },
  },
];

/**
 * `routers/api_keys.py` ApiKeyRecord fixtures. `key-2` is `last_used: null`
 * (the "Never" case) and `key-3` is `revoked: true` — deliberately one of
 * each. `expires_at` is computed from load time (+30 days) so no test rots on
 * a calendar date, mirroring how `account_name: null` gets exactly one row above rather
 * than none, since a table cell that mishandles either shape only shows up
 * against a fixture that actually carries it.
 */
const DAY_MS = 24 * 60 * 60 * 1000;
const LOADED_AT = Date.now();
const IN_30_DAYS = new Date(LOADED_AT + 30 * DAY_MS).toISOString();

export const API_KEYS: ApiKey[] = [
  {
    key_id: "key-1",
    owner_email: "ci-bot@example.org",
    scopes: ["requests:create", "requests:read"],
    created_at: "2026-08-01T09:00:00+00:00",
    last_used: "2026-08-10T14:00:00+00:00",
    revoked: false,
    expires_at: IN_30_DAYS,
    created_by: "creator@example.com",
  },
  {
    key_id: "key-2",
    owner_email: "reports@example.org",
    scopes: ["audit:read"],
    created_at: "2026-08-05T12:00:00+00:00",
    last_used: null,
    revoked: false,
    expires_at: IN_30_DAYS,
  },
  {
    key_id: "key-3",
    owner_email: "old-integration@example.org",
    scopes: ["approvals:write"],
    created_at: "2026-07-01T08:00:00+00:00",
    last_used: "2026-07-15T10:00:00+00:00",
    revoked: true,
    expires_at: IN_30_DAYS,
  },
];

export const ROLES: Role[] = [
  { name: "AdministratorAccess", provider: "aws", time_limited: true, duration_hours: 12 },
  { name: "ReadOnlyAccess", provider: "aws", time_limited: false, duration_hours: null },
  { name: "AdminPermissions", provider: "tencent", time_limited: true, duration_hours: 8 },
  { name: "ReadOnly", provider: "tencent", time_limited: false, duration_hours: null },
];

// TASK 10 REMOVAL: `POLICIES` (`routers/policies.py` PolicySummary fixtures,
// Phase 6 Task 16) lived here. Task 6 deleted the `/v1/policies` backend
// route outright (`feat(api): list-level /v1/rules replaces /v1/policies and
// the posture routes`); `RULESET` below is its sole replacement and now
// carries the "one of each shape" fixture discipline this comment used to
// describe for policies.

/**
 * `routers/scim_admin.py` ScimGroupRecord fixtures — the LIVE directory
 * (Task 16b).
 *
 * `data-team` and `sre` are the two groups `RULESET` already references (see
 * below), so the table keeps rendering the same names. `platform-oncall` is
 * the load-bearing
 * one: it is live but referenced by NO policy, which is precisely the case the
 * derived-from-policies option list could never offer and the whole reason
 * this endpoint exists.
 *
 * The DANGLING id from `pol-stale` (`99999999-...`) is deliberately ABSENT
 * here — that is what "no longer exists in the directory" means, and the
 * dialog re-adds it for the policy that references it.
 */
export const SCIM_GROUPS: ScimGroup[] = [
  {
    scim_id: "11111111-1111-4111-8111-111111111111",
    display_name: "data-team",
    member_count: 12,
  },
  {
    scim_id: "22222222-2222-4222-8222-222222222222",
    display_name: "sre",
    member_count: 7,
  },
  {
    scim_id: "33333333-3333-4333-8333-333333333333",
    display_name: "platform-oncall",
    member_count: 3,
  },
];

/**
 * `routers/accounts.py` AdminPermission fixtures — the UNFILTERED authoring
 * catalog (Task 16b).
 *
 * TWO PROPERTIES THIS FIXTURE ENCODES, both load-bearing:
 *
 *  1. `alicloud` IS NON-EMPTY. Its accounts carry no `available_roles`, so
 *     these names come from `alicloud_access_config_ids` alone. Task 16's
 *     static map had to leave alicloud empty; the union the server now
 *     returns is what fixes it.
 *  2. It contains permissions `ROLES` (the eligibility-filtered picker
 *     fixture) does not. An admin must be able to author a policy for a
 *     permission they are not themselves eligible for.
 */
export const ADMIN_PERMISSIONS: AdminPermission[] = [
  { provider: "alicloud", name: "AliyunOSSFullAccess" },
  { provider: "alicloud", name: "AliyunRAMReadOnly" },
  { provider: "aws", name: "AdministratorAccess" },
  { provider: "aws", name: "ReadOnlyAccess" },
  { provider: "tencent", name: "AdminPermissions" },
  { provider: "tencent", name: "Billing" },
  { provider: "tencent", name: "ReadOnly" },
  // NOT in Task 16's static map, and NOT in the ROLES picker fixture. This
  // one name is what makes the "unfiltered catalog" test able to FAIL: every
  // other tencent name above was already in the hardcoded map, so a test
  // asserting only those would pass just as well against the old code.
  { provider: "tencent", name: "SecurityAudit" },
];

/** `GET /v1/github/team-catalog`: one open team and one blocked one. */
export const GITHUB_TEAM_CATALOG: GitHubTeamCatalog = {
  teams: [
    { team_id: "101", name: "platform", slug: "platform", blocked: false },
    { team_id: "103", name: "gh-admins", slug: "gh-admins", blocked: true },
  ],
  published_at: "2026-08-20T00:00:00+00:00",
};

/**
 * `routers/rules.py` RulesetRead fixture (Task 10) — the ordered access-rules
 * console's data. Deliberately one rule per shape the console must render,
 * same "one of each" discipline the deleted `POLICIES` fixture used:
 *
 *  - `rule-allow`: `action: "allow"`, `accounts: ["*"]` / `permissions: ["*"]`
 *    (the "All accounts"/"All permissions" rendering), principal is a single
 *    LIVE group (`sre`, joined against `LIVE_GROUPS` in handlers.ts).
 *  - `rule-approval`: `action: "require_approval"`, scoped to real accounts
 *    and permissions, principal is `everyone: true` (the most permissive
 *    principal shape, paired with the least permissive action on purpose —
 *    don't let one row's shapes correlate with each other).
 *  - `rule-deny`: `action: "deny"`, `enabled: false` — the disabled-row
 *    rendering (opacity-60, but still editable and still occupying its
 *    position), principal is `users` only (no groups, no everyone).
 *  - `rule-stale-group`: principal names a group `LIVE_GROUPS` does not
 *    contain (`exists: false`, `display_name: null`) — the dangling-group
 *    badge, the same fail-closed shape the deleted `POLICIES` fixture's
 *    `pol-stale` row pinned.
 *
 * `version: 3` is arbitrary but non-zero/non-one, chosen so a test asserting
 * "the PUT body's version equals the loaded version" cannot pass by coincidence
 * against a hardcoded `1`.
 */
export const RULESET: Ruleset = {
  version: 3,
  default_action: "deny",
  rules: [
    {
      rule_id: "rule-allow",
      description: "Allow read-only for SRE everywhere",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["*"],
      principal: {
        everyone: false,
        groups: [
          { scim_id: "22222222-2222-4222-8222-222222222222", display_name: "sre", exists: true },
        ],
        users: [],
      },
      action: "allow",
      enabled: true,
      created_at: "2026-08-15T09:00:00+00:00",
      updated_at: "2026-08-15T09:00:00+00:00",
      updated_by: "admin@example.org",
    },
    {
      rule_id: "rule-approval",
      description: "Require approval for tencent Billing",
      providers: ["tencent"],
      accounts: ["200000000001"],
      permissions: ["Billing"],
      principal: { everyone: true, groups: [], users: [] },
      action: "require_approval",
      enabled: true,
      created_at: "2026-08-16T09:00:00+00:00",
      updated_at: "2026-08-16T09:00:00+00:00",
      updated_by: "admin@example.org",
    },
    {
      rule_id: "rule-deny",
      description: "Deny two named users",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["AdministratorAccess"],
      principal: { everyone: false, groups: [], users: ["blocked@example.org"] },
      action: "deny",
      // Disabled: pins the greyed-but-editable-and-positioned rendering.
      enabled: false,
      created_at: "2026-08-17T09:00:00+00:00",
      updated_at: "2026-08-17T09:00:00+00:00",
      updated_by: "admin@example.org",
      // Task 10 fix-forward: pins that a rule CARRYING agent_initiated
      // survives an edit-and-save round trip unchanged (see
      // RulesSection.test.tsx's "preserves agent_initiated" tests). The
      // other three fixture rules all OMIT the field, covering the
      // absent-stays-absent half of the same tri-state contract.
      agent_initiated: true,
    },
    {
      rule_id: "rule-stale-group",
      description: "References a group no longer in the directory",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["ReadOnlyAccess"],
      principal: {
        everyone: false,
        groups: [
          { scim_id: "99999999-9999-4999-8999-999999999999", display_name: null, exists: false },
        ],
        users: [],
      },
      action: "allow",
      enabled: true,
      created_at: "2026-08-18T09:00:00+00:00",
      updated_at: "2026-08-18T09:00:00+00:00",
      updated_by: "admin@example.org",
    },
  ],
  updated_at: "2026-08-18T09:00:00+00:00",
  updated_by: "admin@example.org",
};

/**
 * `routers/scim_admin.py` ScimTokenRecord fixtures. Note what is ABSENT: no
 * secret field of any kind — the model is an allowlist server-side, and the
 * plaintext exists only on the create response. `tok-1` was last used an hour
 * before load (the boundary records it at most hourly); `tok-0` is revoked and
 * never used.
 */
export const SCIM_TOKENS: ScimToken[] = [
  {
    token_id: "tok-1",
    created_at: "2026-08-01T09:00:00+00:00",
    created_by: "admin@example.org",
    revoked: false,
    last_used: new Date(LOADED_AT - 60 * 60 * 1000).toISOString(),
    revoked_at: null,
  },
  {
    token_id: "tok-0",
    created_at: "2026-07-01T09:00:00+00:00",
    created_by: "admin@example.org",
    revoked: true,
    last_used: null,
    revoked_at: "2026-07-20T09:00:00+00:00",
  },
];

/**
 * `routers/scim_admin.py` ScimHealth fixture.
 *
 * `scim_base_url` carries NO TRAILING SLASH — a verified JumpCloud connector
 * failure mode, and the exact string an admin copies. It is deliberately built
 * on the same `api.test` origin the rest of these fixtures use: any other host
 * would trip `readonly-guard.test.ts`'s third-party-origin scan.
 */
export const SCIM_HEALTH: ScimHealth = {
  user_count: 42,
  active_user_count: 40,
  group_count: 5,
  last_push_at: "2026-08-11T12:00:00+00:00",
  scim_base_url: "https://api.test/scim/v2",
  has_active_token: true,
};

/**
 * `GET /v1/admin/account-sync` fixture. Both providers completed at fixed past
 * times and nothing has been requested, so the console starts idle. Fixed
 * timestamps keep the output independent of the wall clock.
 */
export const ACCOUNT_SYNC_STATUS: AccountSyncStatus = {
  last_requested: null,
  cooldown_until: null,
  providers: [
    {
      provider: "aws",
      display_name: "AWS",
      status: "completed",
      at: "2026-10-18T08:00:00+00:00",
      details: {},
    },
    {
      provider: "tencent",
      display_name: "Tencent Cloud",
      status: "completed",
      at: "2026-10-18T08:00:00+00:00",
      details: {},
    },
  ],
};

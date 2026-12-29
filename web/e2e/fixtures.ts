// web/e2e/fixtures.ts
//
// The E2E harness: a real browser against the real built bundle, with the
// identity provider and the API both replaced at the network boundary.
//
// EVERY FIXTURE BELOW IS IN THE SHIPPED WIRE SHAPE (`src/api/schemas.py`, and
// the contract-reconciliation §1 that governs it). `web/src/mocks/data.ts` is
// the proven-correct reference these mirror. This matters more here than in a
// unit test: a wrong field name does not throw, it renders an empty table — and
// an assertion that then passes because the page is blank is worse than no test.
// Specifically there is NO `requester_email`, NO `grant_id`, NO `user_email`,
// NO `decided_at`, NO `approver_email`, NO `principal`, and the request detail
// carries its timeline under `audit_timeline`, never `audit`.
import { test as base, type Page, type Route } from "@playwright/test";

/** The API origin the intercepted config.json points the app at. */
const API = "https://api.e2e.test";

/**
 * The signed-in identity.
 *
 * The injected test token bypasses AuthProvider entirely (see
 * `seedTestToken`/`__CLOUD_ACCESS_TEST_TOKEN__` below) — the SPA never
 * inspects it and never learns an email from it. This address is what
 * `GET /v1/me` (stubbed below) reports, so this is the ONLY place the
 * viewer's identity comes from, and it keeps the sidebar footer and the API's
 * notion of the viewer in agreement.
 *
 * It is ALSO load-bearing for Home: `HomePage` filters its rows with
 * `sameEmail(grant.requester, me.data.email)` — the /v1/me email, not the auth
 * one. A mismatch here renders "You have no active access" and the flow-2
 * assertions fail against an empty section rather than a wrong one.
 */
const ME = {
  email: "e2e@example.org",
  actor_type: "user",
  is_admin: false,
  // `meta.py` sandbox block. `visible` shows the Sandbox nav group and opens
  // the /sandbox routes; `accepting` is the rollout flag (new requests open).
  sandbox: { visible: true, accepting: true },
};

/** Same identity, admin — the ONLY difference. See `signedInAdmin` below. */
const ME_ADMIN = { ...ME, is_admin: true };

/** Not an admin: a console role granting Edit on Workflows and on Requests and grants. */
const ME_EDITOR = {
  ...ME,
  sandbox: { visible: false, accepting: false },
  permissions: { workflows: "edit", requests: "edit" },
};

/** Not an admin: a console role granting Audit log and Workflows at Read. */
const ME_VIEWER = {
  ...ME,
  sandbox: { visible: false, accepting: false },
  permissions: { audit: "read", workflows: "read" },
};

/**
 * RequestRecord[] — `schemas.py RequestSummary`.
 *
 * Three rows, each earning its place:
 *  - `r-2001` pending, the row flow 3 filters to, expands and opens.
 *  - `r-2002` expired, which is what puts a row in Home's "Recently ended"
 *    section and therefore what makes the disabled "Request again" control
 *    exist to be asserted on.
 *  - `r-2003` denied and NOT ours, with `account_name: null` — the nullable
 *    field that catches a cell rendering the literal text "null".
 *
 * The `role` values are deliberately DISTINCT across rows. Every one of these
 * renders on the Requests page, and Playwright's `getByText` is strict-mode
 * single-match: two rows sharing a role would turn flow 3's role assertion into
 * a strict-mode violation rather than a passing check.
 */
const REQUESTS = [
  {
    request_id: "r-2001",
    requester: "e2e@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "ReadOnlyAccess",
    status: "pending",
    justification: "Smoke test justification",
    source: "slack",
    created_at: "2026-08-07T09:15:00+00:00",
    approver: null,
    resolved_at: null,
    granted_at: null,
    expires_at: null,
    denial_reason: null,
  },
  {
    request_id: "r-2002",
    requester: "e2e@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "BillingReadAccess",
    status: "expired",
    justification: "Cost review",
    source: "web",
    created_at: "2026-08-01T07:00:00+00:00",
    approver: "admin@example.org",
    resolved_at: "2026-08-01T19:02:00+00:00",
    granted_at: "2026-08-01T07:02:30+00:00",
    expires_at: "2026-08-01T19:02:00+00:00",
    denial_reason: null,
  },
  {
    request_id: "r-2003",
    requester: "other@example.org",
    provider: "tencent",
    account_id: "200000000001",
    // NULLABLE on the shipped schema. One null row is deliberate.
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
    // A SECOND pending row, distinct from r-2001, so admin-approve.spec.ts
    // can approve two different rows in one test without either action's
    // refetch racing the other's row identity. Distinct `role` from every
    // other row for the same strict-mode-single-match reason documented
    // above.
    request_id: "r-2004",
    requester: "other@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "SecurityAudit",
    status: "pending",
    justification: "Second pending row for admin-approve.spec.ts",
    source: "web",
    created_at: "2026-08-09T10:00:00+00:00",
    approver: null,
    resolved_at: null,
    granted_at: null,
    expires_at: null,
    denial_reason: null,
  },
];

/**
 * Grant[] — `schemas.py GrantSummary`. A grant is a PROJECTION of a request
 * keyed on `request_id`: no `grant_id`, no `user_email`, no `revoked_at`. It
 * reuses the eleven-member REQUEST status vocabulary, so `granted` is the live
 * state here, not a separate `active`.
 *
 * `requester` must equal `ME.email` or Home filters this row away.
 */
const GRANTS = [
  {
    request_id: "r-2000",
    requester: "e2e@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "AdministratorAccess",
    status: "granted",
    granted_at: "2026-08-07T11:05:30+00:00",
    expires_at: "2026-08-07T23:05:00+00:00",
    source: "web",
  },
];

/**
 * Account[] / Role[] — `schemas.py AccountSummary` / `RoleSummary`. Needed by
 * `create-request.spec.ts`: `NewRequestDialog` populates its account/role
 * pickers from `GET /v1/accounts` and `GET /v1/roles`, both unpaginated.
 */
const ACCOUNTS = [
  { account_id: "123456789012", account_name: "demo-prod", provider: "aws", label: "demo-prod (123456789012)" },
];

const ROLES = [
  { name: "ReadOnlyAccess", provider: "aws", time_limited: false, duration_hours: null },
  { name: "AdministratorAccess", provider: "aws", time_limited: true, duration_hours: 12 },
];

/**
 * AuditEvent[] — `schemas.py AuditEvent`. `details` and `provider` are nullable.
 *
 * Exactly ONE `request.created` across the whole array, and the request-detail
 * timeline below reuses this same array. `humanizeAction` renders it as
 * "Request created", and both flow 3 and flow 4 assert on that string with a
 * strict-mode single-match locator — a second `request.created` would break
 * both.
 */
const AUDIT = [
  {
    event_id: "e-2001",
    timestamp: "2026-08-07T11:00:00+00:00",
    actor: "e2e@example.org",
    actor_type: "user",
    action: "request.created",
    provider: "aws",
    request_id: "r-2001",
    details: { source: "slack" },
  },
  {
    event_id: "e-2002",
    timestamp: "2026-08-08T02:00:00+00:00",
    actor: "system",
    actor_type: "system",
    action: "sync.completed",
    // Both nullable; a sync event carries neither.
    provider: null,
    request_id: null,
    details: { accounts: 292 },
  },
];

/**
 * Workflow[] — `routers/workflows.py` WorkflowSummary (Task 11). Lands in
 * THIS commit's dispatcher (Ruling 32) so Task 12's spec is not the first
 * thing to need a `/v1/workflows` branch, and so unrelated specs asserting
 * on the nav's item COUNT (none currently do — verified: `smoke.spec.ts` and
 * `screenshots.spec.ts` both select nav links BY NAME) still see a page that
 * answers rather than 404s if they happen to visit it. Non-empty, unlike the
 * plan's own `{items: []}` suggestion: an empty list would make every
 * screenshot of `/workflows` show only the empty state.
 */
const WORKFLOWS = [
  {
    workflow_id: "wf-e2e-1",
    name: "Auto-approve read-only",
    description: null,
    enabled: true,
    priority: 1,
    trigger: "request.created",
    conditions: { permissions_in: ["ReadOnlyAccess"] },
    action: { auto_approve: true, duration_hours: 4 },
    created_by: "admin@example.org",
    created_at: "2026-08-01T00:00:00+00:00",
    updated_by: null,
    updated_at: null,
  },
];

/**
 * Task 12 — `ScimGroupRecord`/`AdminPermission` (`GET /v1/scim/groups`,
 * `GET /v1/admin/permissions`). `WorkflowsList` now fetches both to feed the
 * builder dialog's condition editor (groups by NAME, permissions from the
 * unfiltered admin catalog), so `workflows.spec.ts` is the first spec that
 * needs either stubbed — every other spec never mounts `WorkflowsList`.
 */
const SCIM_GROUPS = [
  { scim_id: "e2e-group-1", display_name: "platform-team", member_count: 4 },
];

const ADMIN_PERMISSIONS = [
  { provider: "aws", name: "ReadOnlyAccess" },
  { provider: "aws", name: "AdministratorAccess" },
];

/**
 * Task 11 — the rest of the admin Settings page's reads
 * (`SettingsPage` mounts `AutoApproveToggle`, the API-key table,
 * `RulesSection`, and `ScimProvisioningSection`, all inside the same admin
 * gate). Before this, NOTHING here stubbed any of these four routes, so the
 * only existing spec that ever visits `/settings`
 * (`screenshots.spec.ts`, gated behind `CAPTURE_SCREENSHOTS=1`) rendered a
 * page of error banners under a passing heading assertion — the exact
 * "plausible-looking but useless" capture that spec's own header warns
 * against. GET-only: no spec here mutates any of these, so no per-test
 * mutable state is needed the way `WORKFLOWS`/`state.workflows` above is.
 *
 * `RULESET` is a three-rule document mirroring `mocks/data.ts`'s own
 * `RULESET` fixture in shape (mixed actions so badges differ, one row with a
 * non-empty `groups`/`users` principal) — `rules-reorder.spec.ts` overrides
 * `/v1/rules` itself with a spec-local `page.route` for its OWN document and
 * the mutable PUT behavior it needs; this module-level fixture only has to
 * be non-empty and well-shaped for every OTHER spec that merely visits
 * Settings incidentally (namely `screenshots.spec.ts`).
 */
const RULESET = {
  version: 1,
  default_action: "deny" as const,
  rules: [
    {
      rule_id: "rule-e2e-allow",
      description: "Allow read-only for everyone",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["ReadOnlyAccess"],
      principal: { everyone: true, groups: [], users: [] },
      action: "allow" as const,
      enabled: true,
      created_at: "2026-08-01T00:00:00+00:00",
      updated_at: "2026-08-01T00:00:00+00:00",
      updated_by: "admin@example.org",
    },
    {
      rule_id: "rule-e2e-approval",
      description: "Require approval for platform-team",
      providers: ["tencent"],
      accounts: ["*"],
      permissions: ["Billing"],
      principal: {
        everyone: false,
        groups: [{ scim_id: "e2e-group-1", display_name: "platform-team", exists: true }],
        users: [],
      },
      action: "require_approval" as const,
      enabled: true,
      created_at: "2026-08-02T00:00:00+00:00",
      updated_at: "2026-08-02T00:00:00+00:00",
      updated_by: "admin@example.org",
    },
    {
      rule_id: "rule-e2e-deny",
      description: "Deny a named user",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["AdministratorAccess"],
      principal: { everyone: false, groups: [], users: ["blocked@example.org"] },
      action: "deny" as const,
      enabled: true,
      created_at: "2026-08-03T00:00:00+00:00",
      updated_at: "2026-08-03T00:00:00+00:00",
      updated_by: "admin@example.org",
    },
  ],
  updated_at: "2026-08-03T00:00:00+00:00",
  updated_by: "admin@example.org",
};

const API_KEYS = [
  {
    key_id: "key-e2e-1",
    owner_email: "automation@example.org",
    scopes: ["requests:read", "audit:read"],
    created_at: "2026-08-01T00:00:00+00:00",
  },
];

const SCIM_HEALTH = {
  user_count: 12,
  active_user_count: 10,
  group_count: 2,
  last_push_at: "2026-08-10T00:00:00+00:00",
  scim_base_url: "https://api.e2e.test/scim/v2",
  has_active_token: true,
};

const SCIM_TOKENS = [
  {
    token_id: "scim-token-e2e-1",
    created_at: "2026-08-01T00:00:00+00:00",
    created_by: "admin@example.org",
    revoked: false,
    last_used: null,
    revoked_at: null,
  },
];

const AUTO_APPROVE = { auto_approve: false };

/** The runtime config the app boots against. */
function configBody(allowTestTokenInjection: boolean): string {
  return JSON.stringify({
    apiBaseUrl: API,
    oauth: { clientId: "e2e" },
    environment: "e2e",
    // Present only when true. The PRODUCTION object omits this key entirely,
    // which `loadConfig` defaults to false — see the negative control in
    // smoke.spec.ts, which serves exactly that omitted-key shape.
    ...(allowTestTokenInjection ? { allowTestTokenInjection: true } : {}),
  });
}

/**
 * Serve `/config.json`. Registered BEFORE `page.goto`, and `main.tsx` awaits
 * `loadConfig()` before it renders anything, so the interception always wins the
 * race against the app's boot fetch. Whether a `config.json` exists on disk is
 * therefore irrelevant to every flow here.
 */
export async function routeConfig(page: Page, allowTestTokenInjection: boolean): Promise<void> {
  await page.route("**/config.json", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: configBody(allowTestTokenInjection),
    }),
  );
}

/** Seed the bypass global before ANY app script executes. */
export async function seedTestToken(page: Page): Promise<void> {
  await page.addInitScript(() => {
    (window as unknown as Record<string, string>)["__CLOUD_ACCESS_TEST_TOKEN__"] = "e2e-token";
  });
}

function json(route: Route, body: unknown): Promise<void> {
  return route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(body),
  });
}

/**
 * Stub the whole `/v1/*` surface behind ONE route with explicit pathname
 * dispatch.
 *
 * Deliberately not several overlapping `page.route` globs. `**\/v1/requests*`
 * and `**\/v1/requests/r-2001*` both match the detail URL, so which one answers
 * depends on Playwright's registration-order precedence — a property no
 * assertion here should rest on. Parsing the URL and testing the pathname is
 * order-independent, and it makes the list-vs-detail split explicit rather than
 * emergent.
 */
/**
 * A response the caller controls per-call, for Task 10's admin-action specs.
 * `undefined` (the default) means "answer normally"; setting it to an error
 * tuple makes the NEXT matching write request fail that way exactly once,
 * then reverts to normal — modeling a transient conflict rather than a
 * permanent one.
 */
export interface ActionOverride {
  status: number;
  code: string;
  message: string;
  /**
   * When set, the STORED row is mutated to this status at the same time the
   * error is returned — simulating some other actor (Slack) having changed
   * it in the window between the admin's click and this answer. Without
   * this, "the row corrects itself" would be unfalsifiable: the row would
   * just keep showing whatever it already was.
   */
  simulatedStatus?: (typeof REQUESTS)[number]["status"];
}

/**
 * Mutable per-test state for the write endpoints. Exists so
 * `admin-approve.spec.ts` can simulate Slack having already acted on a
 * request BETWEEN the admin's click and the server's answer: the override
 * fires once, and the STORED row is mutated at the same time, so the
 * following refetch reflects the changed state — exactly what makes a
 * 409-then-refetch assertion unfakeable.
 */
export interface WriteState {
  requests: typeof REQUESTS;
  nextApproveResult: ActionOverride | null;
  nextDenyResult: ActionOverride | null;
  nextRevokeResult: ActionOverride | null;
  /**
   * Task 12: a per-test mutable copy of `WORKFLOWS`, so a POST from the
   * builder dialog is reflected on the next `GET /v1/workflows` refetch --
   * the same "push, then let the list's own refetch pick it up" shape
   * `POST /v1/requests` already uses below, rather than a fire-and-forget
   * echo that the list never actually sees.
   */
  workflows: typeof WORKFLOWS;
}

function errorJson(
  route: Route,
  override: ActionOverride,
  requestId: string,
  state: WriteState,
  targetId: string,
) {
  if (override.simulatedStatus) {
    const record = state.requests.find((r) => r.request_id === targetId);
    if (record) record.status = override.simulatedStatus;
  }
  return route.fulfill({
    status: override.status,
    contentType: "application/json",
    body: JSON.stringify({ code: override.code, message: override.message, request_id: requestId }),
  });
}

async function installApiMocks(page: Page, me: typeof ME, state: WriteState): Promise<void> {
  await page.route(`${API}/v1/**`, async (route) => {
    const url = new URL(route.request().url());
    const { pathname, searchParams } = url;
    const method = route.request().method();

    if (pathname === "/v1/me") return json(route, me);

    // --- Phase 4 write endpoints (Task 10) --------------------------------
    const approve = /^\/v1\/requests\/([^/]+)\/approve$/.exec(pathname);
    if (method === "POST" && approve) {
      const id = decodeURIComponent(approve[1]!);
      const override = state.nextApproveResult;
      if (override) {
        state.nextApproveResult = null;
        return errorJson(route, override, "e2e-approve-conflict", state, id);
      }
      const record = state.requests.find((r) => r.request_id === id);
      if (record) record.status = "approved";
      return json(route, { request_id: id, status: "approved" });
    }
    const deny = /^\/v1\/requests\/([^/]+)\/deny$/.exec(pathname);
    if (method === "POST" && deny) {
      const id = decodeURIComponent(deny[1]!);
      const override = state.nextDenyResult;
      if (override) {
        state.nextDenyResult = null;
        return errorJson(route, override, "e2e-deny-conflict", state, id);
      }
      const record = state.requests.find((r) => r.request_id === id);
      if (record) record.status = "denied";
      return json(route, { request_id: id, status: "denied" });
    }
    const revoke = /^\/v1\/grants\/([^/]+)\/revoke$/.exec(pathname);
    if (method === "POST" && revoke) {
      const id = decodeURIComponent(revoke[1]!);
      const override = state.nextRevokeResult;
      if (override) {
        state.nextRevokeResult = null;
        return errorJson(route, override, "e2e-revoke-conflict", state, id);
      }
      const record = state.requests.find((r) => r.request_id === id);
      if (record) record.status = "revoked";
      return json(route, { request_id: id, status: "revoked" });
    }
    if (method === "POST" && pathname === "/v1/requests") {
      const key = route.request().headers()["idempotency-key"];
      if (!key || !key.trim()) {
        return route.fulfill({
          status: 400,
          contentType: "application/json",
          body: JSON.stringify({
            code: "missing_idempotency_key",
            message: "Idempotency-Key header is required",
            request_id: "e2e-missing-key",
          }),
        });
      }
      const body = route.request().postDataJSON() as {
        provider: string;
        account_id: string;
        role: string;
        justification: string;
      };
      const newId = `r-e2e-new-${state.requests.length}`;
      state.requests.push({
        request_id: newId,
        requester: me.email,
        provider: body.provider,
        account_id: body.account_id,
        account_name: "demo-prod",
        role: body.role,
        status: "pending",
        justification: body.justification,
        source: "web",
        created_at: new Date().toISOString(),
        approver: null,
        resolved_at: null,
        granted_at: null,
        expires_at: null,
        denial_reason: null,
      });
      return route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({ request_id: newId, status: "pending" }),
      });
    }

    // Detail BEFORE list: `/v1/requests/r-2001` must not be answered by the
    // list branch. `{request, audit_timeline}` — the shipped key is
    // `audit_timeline`, NOT `audit`.
    const detail = /^\/v1\/requests\/([^/]+)$/.exec(pathname);
    if (detail) {
      const id = decodeURIComponent(detail[1]!);
      const record = state.requests.find((request) => request.request_id === id);
      if (!record) {
        return route.fulfill({
          status: 404,
          contentType: "application/json",
          body: JSON.stringify({
            code: "not_found",
            message: "Request not found",
            request_id: "e2e-req",
          }),
        });
      }
      return json(route, {
        request: record,
        audit_timeline: AUDIT.filter((event) => event.request_id === id),
      });
    }

    // Every list endpoint returns the same envelope. `next_token: null` is the
    // ONLY terminator — an empty `items` array is not one — so these terminate
    // honestly on the first page.
    //
    // `status` is HONORED rather than ignored. A stub that returns every row
    // regardless of the query would leave flow 3's filter assertion passing
    // identically before and after the select — it would prove the URL changed
    // and nothing more. Filtering here is what makes the disappearance of the
    // non-matching rows an actual observation.
    if (pathname === "/v1/requests") {
      const status = searchParams.get("status");
      const items = status ? state.requests.filter((request) => request.status === status) : state.requests;
      return json(route, { items, next_token: null });
    }
    if (pathname === "/v1/grants") return json(route, { items: GRANTS, next_token: null });
    if (pathname === "/v1/audit") return json(route, { items: AUDIT, next_token: null });
    // Unpaginated, exactly like the real accounts.py/roles.py routers.
    if (pathname === "/v1/accounts") return json(route, { items: ACCOUNTS, next_token: null });
    if (pathname === "/v1/roles") return json(route, { items: ROLES, next_token: null });
    if (pathname === "/v1/scim/groups") return json(route, { items: SCIM_GROUPS, next_token: null });
    if (pathname === "/v1/admin/permissions") {
      return json(route, { items: ADMIN_PERMISSIONS, next_token: null });
    }

    // Task 11 -- the rest of the admin Settings page's reads (see RULESET's
    // own docblock above for why these exist). `getRuleset` and
    // `getScimHealth`/`getAutoApprove` return the raw object, not a
    // `{items, next_token}` envelope; `listApiKeys` unwraps `api_keys`;
    // `listScimTokens` unwraps `items`.
    //
    // EVERY BRANCH IS EXPLICITLY GATED ON `method === "GET"`: none of these
    // four routes' write verbs are stubbed anywhere (no spec here posts an
    // API key, mints a SCIM token, or flips auto-approve against this
    // fixture), so a write hitting one of them by mistake — a bug in a
    // future spec, a stray click during an unrelated flow — must fall
    // through to the loud 501 "no stub" catch-all at the end of this
    // function, not silently succeed against a GET-shaped body it was never
    // meant to answer.
    if (method === "GET" && pathname === "/v1/rules") return json(route, RULESET);
    if (method === "GET" && pathname === "/v1/api-keys") return json(route, { api_keys: API_KEYS });
    if (method === "GET" && pathname === "/v1/scim/health") return json(route, SCIM_HEALTH);
    if (method === "GET" && pathname === "/v1/scim-tokens") return json(route, { items: SCIM_TOKENS });
    if (method === "GET" && pathname === "/v1/config/auto-approve") return json(route, AUTO_APPROVE);

    // Task 11/12 -- unpaginated, exactly like the real workflows.py router
    // (`list_workflows()` is a full scan). `/v1/workflows/order` is declared
    // BEFORE `/v1/workflows/{id}`, same reasoning the router's own docstring
    // gives: the literal path segment "order" would otherwise be consumed as
    // a workflow_id by an earlier, more general branch.
    if (method === "PUT" && pathname === "/v1/workflows/order") {
      return json(route, { items: state.workflows, next_token: null });
    }
    // Task 12: POST echoes the authored body back with a generated id, and
    // PUSHES it into the per-test state so the list's post-mutation
    // `["workflows"]` refetch actually shows the new row -- an echo the list
    // never sees would make the e2e spec's "the new row's condition chips
    // render" assertion pass against a row that was never really stored.
    if (method === "POST" && pathname === "/v1/workflows") {
      const body = route.request().postDataJSON() as {
        name: string;
        description?: string | null;
        enabled: boolean;
        priority: number;
        conditions: Record<string, unknown>;
        action: Record<string, unknown>;
      };
      const created = {
        workflow_id: `wf-e2e-new-${state.workflows.length}`,
        name: body.name,
        description: body.description ?? null,
        enabled: body.enabled,
        priority: body.priority,
        trigger: "request.created",
        conditions: body.conditions,
        action: body.action,
        created_by: me.email,
        created_at: new Date().toISOString(),
        updated_by: null,
        updated_at: null,
      };
      state.workflows.push(created as (typeof WORKFLOWS)[number]);
      return route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify(created),
      });
    }
    const workflowDetail = /^\/v1\/workflows\/([^/]+)$/.exec(pathname);
    if (workflowDetail) {
      const id = decodeURIComponent(workflowDetail[1]!);
      if (method === "PUT") {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        const index = state.workflows.findIndex((w) => w.workflow_id === id);
        const updated = { ...state.workflows[index], ...body, workflow_id: id };
        if (index >= 0) state.workflows[index] = updated as (typeof WORKFLOWS)[number];
        return json(route, updated);
      }
      if (method === "DELETE") {
        state.workflows = state.workflows.filter((w) => w.workflow_id !== id);
        return route.fulfill({ status: 204, body: "" });
      }
    }
    if (pathname === "/v1/workflows") {
      return json(route, { items: state.workflows, next_token: null });
    }
    // The rule editor's team list. Empty: no spec writes a team rule.
    if (pathname === "/v1/github/team-catalog") {
      return json(route, { teams: [], published_at: "2026-08-20T00:00:00+00:00" });
    }

    // Anything else is a call this harness did not anticipate. Failing loudly
    // beats fulfilling a guess the assertions would then be written around.
    return route.fulfill({
      status: 501,
      contentType: "application/json",
      body: JSON.stringify({
        code: "internal_error",
        message: `e2e harness has no stub for ${pathname}`,
        request_id: "e2e-unstubbed",
      }),
    });
  });
}

function freshWriteState(): WriteState {
  // A per-test structural clone. Sharing the module-level REQUESTS array
  // across tests would let one test's approve/deny mutate the fixture rows
  // another test relies on being pristine.
  return {
    requests: REQUESTS.map((r) => ({ ...r })),
    nextApproveResult: null,
    nextDenyResult: null,
    nextRevokeResult: null,
    workflows: WORKFLOWS.map((w) => ({ ...w })),
  };
}

async function installMocks(page: Page, me: typeof ME, state: WriteState): Promise<void> {
  await routeConfig(page, true);
  await seedTestToken(page);
  await installApiMocks(page, me, state);
}

/**
 * Signed-in fixtures. `signedInViewer` and `signedInEditor` are console role
 * holders at Read and Edit; the first two differ ONLY in `is_admin`.
 *
 * `signedInAdmin` exists because `/v1/audit` is admin-only and the Sidebar
 * filters its "Audit log" item on `me.data?.is_admin === true` — a non-admin
 * never sees the link flow 4 clicks. Nothing else changes: an admin receives
 * everyone's grants server-side, and every grant in this harness belongs to the
 * viewer anyway, so Home renders identically under either fixture.
 */
/**
 * The second parameter is named `provide`, not Playwright's conventional `use`.
 * It is POSITIONAL — Playwright does not care what it is called — and the
 * conventional name collides with React's `use` hook, which
 * `react-hooks/rules-of-hooks` matches on by IDENTIFIER: it would report every
 * fixture here as a hook called outside a component. Renaming keeps that lint
 * guard fully armed across the repo instead of switching it off for `e2e/`.
 */
export const test = base.extend<{
  signedIn: Page;
  signedInAdmin: Page;
  signedInViewer: Page;
  signedInEditor: Page;
  writeState: WriteState;
  adminWriteState: WriteState;
}>({
  // Playwright REQUIRES the literal object-destructuring pattern as the
  // first parameter, even when a fixture depends on nothing — `(_fixtures,
  // provide)` fails at runtime with "First argument must use the object
  // destructuring pattern". The empty pattern is therefore intentional, not
  // an oversight; disable eslint's `no-empty-pattern` for these two lines
  // rather than break the fixture contract to satisfy it.
  // eslint-disable-next-line no-empty-pattern
  writeState: async ({}, provide) => {
    await provide(freshWriteState());
  },
  // eslint-disable-next-line no-empty-pattern
  adminWriteState: async ({}, provide) => {
    await provide(freshWriteState());
  },
  signedIn: async ({ page, writeState }, provide) => {
    await installMocks(page, ME, writeState);
    await provide(page);
  },
  signedInAdmin: async ({ page, adminWriteState }, provide) => {
    await installMocks(page, ME_ADMIN, adminWriteState);
    await provide(page);
  },
  signedInViewer: async ({ page, writeState }, provide) => {
    await installMocks(page, ME_VIEWER, writeState);
    await provide(page);
  },
  signedInEditor: async ({ page, writeState }, provide) => {
    await installMocks(page, ME_EDITOR, writeState);
    await provide(page);
  },
});

export { expect } from "@playwright/test";

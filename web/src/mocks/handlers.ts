// web/src/mocks/handlers.ts
//
// The executable form of the SHIPPED Phase 3a contract: reconciled against
// `src/api/schemas.py`, `src/api/routers/*.py` and `src/api/errors.py`.
//
// These handlers model the API's OBSERVABLE behavior, not its implementation.
// They deliberately do not replicate core's four-partition active-grant scan or
// DynamoDB's post-filter emptiness — a page here is honest. Nor do they scope
// request and grant ROWS to the caller: every identity gets every fixture row
// (only `requester=` is gated, as on the server). Tests that need the
// empty-page-with-a-live-token case install a `server.use(...)` override, which
// is exactly how Tasks 7/10/11 assert it.
import { http, HttpResponse } from "msw";
import {
  ACCOUNTS,
  API_KEYS,
  AUDIT,
  GITHUB_TEAM_CATALOG,
  GRANTS,
  CONSOLE_ROLES_DOC,
  ME_USER,
  PROVIDERS,
  ADMIN_PERMISSIONS,
  REQUESTS,
  ROLES,
  RULESET,
  SCIM_HEALTH,
  SCIM_GROUPS,
  SCIM_TOKENS,
  ACCOUNT_SYNC_STATUS,
  WORKFLOWS,
} from "./data";
import type {
  ConsoleArea,
  ConsoleRole,
  ConsoleRolesDocument,
  AccountSyncStatus,
  ApiKey,
  AuditEvent,
  Me,
  RequestRecord,
  Rule,
  RulePrincipalGroup,
  RuleWrite,
  Ruleset,
  ScimToken,
} from "../api/types";
import { API_KEY_SCOPES } from "../api/types";
import { normalizeEmail } from "../lib/email";
import { makeSandboxHandlers } from "./sandbox";

export const API_BASE = "https://api.test";

/** Page size small enough that the fixtures genuinely exercise pagination. */
const PAGE_SIZE = 2;

/**
 * Who `/v1/me` reports, and therefore whether `/v1/audit` answers or 403s.
 * Mutable so a test can switch to an admin without rebuilding every handler.
 */
let identity: Me = ME_USER;

export function setMockIdentity(next: Me): void {
  identity = next;
}

/** Mirrors the server's console-role check: an admin, or a role holder at `need` or above. */
function allows(area: ConsoleArea, need: "read" | "edit"): boolean {
  if (identity.is_admin) return true;
  const level = identity.permissions?.[area] ?? "none";
  return level === "edit" || (need === "read" && level === "read");
}

/** `SUPPORT_READS` in console_permissions.py: the primary area, or any listed one. */
function allowsAny(...areas: ConsoleArea[]): boolean {
  return areas.some((area) => allows(area, "read"));
}

function forbidden() {
  return errorBody("not_authorized", "Administrator privileges are required", 403);
}

/**
 * `/v1/api-keys` fixtures are MUTABLE module state, mirroring `identity`
 * above: a create/revoke test needs the next `GET` to reflect what it just
 * did, and `resetApiKeys` (called from every test file's `afterEach`, same as
 * `setMockIdentity(ME_USER)`) is what stops one test's mint/revoke from
 * leaking into the next.
 */
let apiKeys: ApiKey[] = [...API_KEYS];

export function resetApiKeys(): void {
  apiKeys = [...API_KEYS];
}

let nextApiKeyId = 100;

/**
 * `/v1/config/auto-approve` fixture — mutable module state, same pattern as
 * `identity`/`apiKeys` above, so a PUT test's next GET reflects what it just
 * wrote. `resetAutoApprove` is called from every test file's `afterEach`
 * alongside `setMockIdentity(ME_USER)`/`resetApiKeys()` to stop one test's
 * flip from leaking into the next.
 */
let autoApprove = false;

export function resetAutoApprove(): void {
  autoApprove = false;
}

// TASK 10 REMOVAL: the deny-by-default posture toggle's fixture and the
// per-permission access fixture (`policies`/`resetPolicies`) lived here.
// Both backend routes were deleted outright in Task 6 (the ordered ruleset
// replaced them) — see the `ruleset`/`resetRuleset` fixture further below,
// which models their sole replacement, `/v1/rules`.

/**
 * `/v1/scim-tokens` fixture — MUTABLE module state, the same pattern as
 * `apiKeys`/`autoApprove` above, so a create/revoke test's next GET reflects
 * what it just did. `resetScimTokens` is called from every test file's
 * `afterEach` so one test's mutation cannot leak into the next.
 */
let scimTokens: ScimToken[] = [...SCIM_TOKENS];

export function resetScimTokens(): void {
  scimTokens = [...SCIM_TOKENS];
}

/**
 * `/v1/rules` fixture (Task 10) — MUTABLE module state, same pattern as
 * `scimTokens`/`autoApprove` above: a Save test's next GET must reflect what
 * it just wrote, and `resetRuleset` (called from every test file's
 * `afterEach`) stops one test's save from leaking into the next.
 *
 * A structured clone, not a shallow spread — `RULESET.rules` holds nested
 * `principal.groups` arrays, and a shallow `{...RULESET}` would let one
 * test's in-place mutation of a nested object corrupt the shared fixture
 * for every test after it.
 */
let ruleset: Ruleset = structuredClone(RULESET);

export function resetRuleset(): void {
  ruleset = structuredClone(RULESET);
}

/**
 * `/v1/console-roles` fixture: mutable like `ruleset`. `enabled = false`
 * models the flag being off (404 `feature_disabled`, which is how the console
 * learns the feature is off). Reset by the shared vitest setup.
 */
let consoleRoles: ConsoleRolesDocument = structuredClone(CONSOLE_ROLES_DOC);
let consoleRolesEnabled = true;

export function resetConsoleRoles(): void {
  consoleRoles = structuredClone(CONSOLE_ROLES_DOC);
  consoleRolesEnabled = true;
}

export function setConsoleRolesEnabled(enabled: boolean): void {
  consoleRolesEnabled = enabled;
}

/**
 * `/v1/admin/account-sync` fixture (manual sync), mutable like `scimTokens`
 * above so a Sync-now test's next GET reflects the POST it just made.
 * `resetAccountSync` is called from a test's `afterEach` to stop one test's
 * cooldown from leaking into the next.
 */
let accountSync: AccountSyncStatus = structuredClone(ACCOUNT_SYNC_STATUS);

export function resetAccountSync(): void {
  accountSync = structuredClone(ACCOUNT_SYNC_STATUS);
}

const ACCOUNT_SYNC_COOLDOWN_MS = 300_000;

let nextScimTokenId = 100;

/**
 * The server's own `{scim_id: display_name}` join, modeled. `rules.py`'s
 * `_live_group_names()` reads the live directory and every read route joins
 * `principal.groups` references through it, so a group id the fixtures know
 * about resolves to a name and anything else comes back `exists: false` —
 * which is exactly the dangling-reference case the UI must flag.
 */
const LIVE_GROUPS: Record<string, string> = {
  "11111111-1111-4111-8111-111111111111": "data-team",
  "22222222-2222-4222-8222-222222222222": "sre",
};

function joinGroups(scimIds: string[]): RulePrincipalGroup[] {
  return scimIds.map((scim_id) => ({
    scim_id,
    display_name: LIVE_GROUPS[scim_id] ?? null,
    exists: scim_id in LIVE_GROUPS,
  }));
}

/** The shipped envelope: `{code, message, request_id}` (errors.py error_body). */
function errorBody(code: string, message: string, status: number) {
  return HttpResponse.json(
    { code, message, request_id: "req-mock" },
    // Every real response carries this header (app.py `_CorrelationIdApp`).
    { status, headers: { "x-request-id": "req-mock" } },
  );
}

/** `to_date` is INCLUSIVE — requests.py rejects only `created_at[:10] > to_date`. */
function withinDates(createdAt: string, from: string | null, to: string | null): boolean {
  const day = createdAt.slice(0, 10);
  if (from && day < from) return false;
  if (to && day > to) return false;
  return true;
}

function matches(haystack: string | null, needle: string): boolean {
  return typeof haystack === "string" && haystack.includes(needle);
}

export const handlers = [
  http.get(`${API_BASE}/v1/me`, () => HttpResponse.json(identity)),

  http.get(`${API_BASE}/v1/providers`, ({ request }) => {
    const params = new URL(request.url).searchParams;
    if (params.get("scope") === "all" && !allowsAny("rules", "audit", "workflows", "requests")) {
      return HttpResponse.json({ detail: "Not authorized" }, { status: 403 });
    }
    const items = params.get("scope") === "all" ? PROVIDERS : PROVIDERS.filter(({ id }) => id !== "aws-gov");
    return HttpResponse.json({ items });
  }),

  http.get(`${API_BASE}/v1/requests`, ({ request }) => {
    const params = new URL(request.url).searchParams;
    let items: RequestRecord[] = REQUESTS;

    const status = params.get("status");
    const provider = params.get("provider");
    // Honored only for someone who sees all rows; discarded otherwise.
    const requester = allows("requests", "read") ? params.get("requester") : null;
    const account = params.get("account");
    const fromDate = params.get("from_date");
    const toDate = params.get("to_date");

    if (status) items = items.filter((r) => r.status === status);
    if (provider) items = items.filter((r) => r.provider === provider);
    if (requester) items = items.filter((r) => r.requester.includes(requester));
    if (account) {
      // account_name is nullable — never call a string method on it unguarded.
      items = items.filter(
        (r) => r.account_id.includes(account) || matches(r.account_name, account),
      );
    }
    if (fromDate || toDate) {
      items = items.filter((r) => withinDates(r.created_at, fromDate, toDate));
    }

    items = [...items].sort((a, b) => b.created_at.localeCompare(a.created_at));

    const start = Number(params.get("next_token") ?? "0");
    const slice = items.slice(start, start + PAGE_SIZE);
    const next = start + PAGE_SIZE < items.length ? String(start + PAGE_SIZE) : null;
    return HttpResponse.json({ items: slice, next_token: next });
  }),

  http.get(`${API_BASE}/v1/requests/:id`, ({ params }) => {
    const record = REQUESTS.find((r) => r.request_id === params.id);
    if (!record) {
      // "Not found" and "not yours" are the SAME response by construction — a
      // distinguishable 403 would be an id-enumeration oracle (requests.py).
      return errorBody("not_found", "Request not found", 404);
    }
    const auditTimeline: AuditEvent[] = AUDIT.filter((e) => e.request_id === record.request_id);
    return HttpResponse.json({ request: record, audit_timeline: auditTimeline });
  }),

  http.get(`${API_BASE}/v1/grants`, ({ request }) => {
    const params = new URL(request.url).searchParams;

    if (params.get("active") === "false") {
      return errorBody(
        "unsupported_filter",
        "active=false is not supported; use GET /v1/requests with a status filter",
        422,
      );
    }

    let items = GRANTS;
    const provider = params.get("provider");
    const requester = allows("requests", "read") ? params.get("requester") : null;
    const account = params.get("account");
    if (provider) items = items.filter((g) => g.provider === provider);
    if (requester) items = items.filter((g) => g.requester.includes(requester));
    if (account) {
      items = items.filter(
        (g) => g.account_id.includes(account) || matches(g.account_name, account),
      );
    }
    return HttpResponse.json({ items, next_token: null });
  }),

  http.get(`${API_BASE}/v1/audit`, ({ request }) => {
    // Admins and `audit` viewers only: audit rows key on the actor, not the
    // requester a row is about, so there is no sound per-user scope (audit.py).
    if (!allows("audit", "read")) return forbidden();

    const params = new URL(request.url).searchParams;
    const fromDate = params.get("from_date");
    const toDate = params.get("to_date");
    if (!fromDate || !toDate) {
      return errorBody("invalid_request", "Request parameters failed validation", 422);
    }
    if (toDate < fromDate) {
      return errorBody("invalid_date_range", "to_date must not precede from_date", 422);
    }

    let items = AUDIT.filter((e) => withinDates(e.timestamp, fromDate, toDate));
    const actor = params.get("actor");
    const action = params.get("action");
    const actorType = params.get("actor_type");
    const provider = params.get("provider");
    if (actor) items = items.filter((e) => e.actor.toLowerCase() === actor.toLowerCase());
    if (action) items = items.filter((e) => e.action === action);
    if (actorType) items = items.filter((e) => e.actor_type === actorType);
    if (provider) items = items.filter((e) => e.provider === provider);

    // Newest first, matching the router's per-page descending sort.
    items = [...items].sort((a, b) => b.timestamp.localeCompare(a.timestamp));
    return HttpResponse.json({ items, next_token: null });
  }),

  // Accounts and roles are UNPAGINATED: always the complete set, next_token
  // always null (accounts.py — truncating with a null token would look exactly
  // like "end of results" while dropping rows).
  http.get(`${API_BASE}/v1/accounts`, ({ request }) => {
    const params = new URL(request.url).searchParams;
    let items = ACCOUNTS;
    const provider = params.get("provider");
    const search = params.get("search");
    if (provider) items = items.filter((a) => a.provider === provider);
    if (search) {
      const needle = search.toLowerCase();
      items = items.filter(
        (a) =>
          a.account_name.toLowerCase().includes(needle) ||
          a.account_id.toLowerCase().includes(needle),
      );
    }
    return HttpResponse.json({ items, next_token: null });
  }),

  http.get(`${API_BASE}/v1/roles`, ({ request }) => {
    const provider = new URL(request.url).searchParams.get("provider");
    if (!provider) {
      return errorBody("invalid_request", "Request parameters failed validation", 422);
    }
    return HttpResponse.json({
      items: ROLES.filter((r) => r.provider === provider),
      next_token: null,
    });
  }),

  // --- Phase 4 write endpoints -----------------------------------------
  // Task 8 adds the client methods and hooks; Tasks 9/10 build the forms
  // that exercise these over MSW. Modeled on the real contract: 201 always
  // from create (even a replay), 400 missing_idempotency_key when the
  // header is absent/blank, and the same minimal {request_id, status} body
  // from every write (see MutationResult in api/client.ts).

  http.post(`${API_BASE}/v1/requests`, async ({ request }) => {
    const key = request.headers.get("Idempotency-Key");
    if (!key || !key.trim()) {
      return errorBody(
        "missing_idempotency_key",
        "Idempotency-Key header is required",
        400,
      );
    }
    return HttpResponse.json({ request_id: "r-mock-new", status: "pending" }, { status: 201 });
  }),

  // Admins and `requests` editors. A role holder cannot approve their own
  // request (core `approve_for_actor`, which also refuses a row with no
  // requester email); denying or revoking it is allowed.
  http.post(`${API_BASE}/v1/requests/:id/approve`, ({ params }) => {
    if (!allows("requests", "edit")) return forbidden();
    const record = REQUESTS.find((r) => r.request_id === params.id);
    if (!record) return errorBody("not_found", "Request not found", 404);
    const owner = normalizeEmail(record.requester);
    if (!identity.is_admin && (!owner || owner === normalizeEmail(identity.email))) {
      return errorBody("self_approval", "You cannot approve your own request.", 403);
    }
    return HttpResponse.json({ request_id: record.request_id, status: "approved" });
  }),

  http.post(`${API_BASE}/v1/requests/:id/deny`, ({ params }) => {
    if (!allows("requests", "edit")) return forbidden();
    const record = REQUESTS.find((r) => r.request_id === params.id);
    if (!record) return errorBody("not_found", "Request not found", 404);
    return HttpResponse.json({ request_id: record.request_id, status: "denied" });
  }),

  http.post(`${API_BASE}/v1/grants/:id/revoke`, ({ params }) => {
    if (!allows("requests", "edit")) return forbidden();
    const record = REQUESTS.find((r) => r.request_id === params.id);
    if (!record) return errorBody("not_found", "Request not found", 404);
    return HttpResponse.json({ request_id: record.request_id, status: "revoked" });
  }),

  // --- Task 13 (Phase 5): admin API-key management ----------------------
  // Human-admin-only on ALL THREE routes (routers/api_keys.py's
  // `_require_human_admin` 403s a non-admin — and an api_key principal
  // outright — before the route body runs). The mocks have no api_key-
  // principal concept, so only the `!identity.is_admin` half is modeled;
  // the actor_type rejection is a server-side guarantee proven by
  // tests/api/test_api_keys_routes.py, not something the SPA can observe.

  http.get(`${API_BASE}/v1/api-keys`, () => {
    if (!allows("api_keys", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json({ api_keys: apiKeys });
  }),

  http.post(`${API_BASE}/v1/api-keys`, async ({ request }) => {
    if (!allows("api_keys", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const body = (await request.json()) as { owner_email?: string; scopes?: string[] };
    const ownerEmail = typeof body.owner_email === "string" ? body.owner_email.trim() : "";
    if (!ownerEmail || !ownerEmail.includes("@")) {
      return errorBody("invalid_request", "owner_email must be an email address", 422);
    }
    const scopes = Array.isArray(body.scopes) ? body.scopes : [];
    const bogus = scopes.find((s) => !(API_KEY_SCOPES as readonly string[]).includes(s));
    if (bogus) {
      return errorBody("invalid_scope", `Unknown scope: ${bogus}`, 400);
    }
    nextApiKeyId += 1;
    const keyId = `key-${nextApiKeyId}`;
    const record: ApiKey = {
      key_id: keyId,
      owner_email: ownerEmail,
      scopes,
      created_at: "2026-08-11T00:00:00+00:00",
      // Mirrors the backend: every key expires 90 days after mint.
      expires_at: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
      revoked: false,
    };
    apiKeys = [...apiKeys, record];
    return HttpResponse.json(
      {
        key_id: keyId,
        owner_email: ownerEmail,
        scopes,
        created_at: record.created_at,
        expires_at: record.expires_at,
        api_key: `cab_mocksecret_${keyId}`,
      },
      { status: 201 },
    );
  }),

  http.delete(`${API_BASE}/v1/api-keys/:keyId`, ({ params }) => {
    if (!allows("api_keys", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const record = apiKeys.find((k) => k.key_id === params.keyId);
    if (!record || record.revoked) {
      return errorBody("not_found", "API key not found or already revoked", 404);
    }
    // A role holder may revoke only keys they own (case-insensitive); admins any.
    if (
      !identity.is_admin &&
      record.owner_email.trim().toLowerCase() !== identity.email.trim().toLowerCase()
    ) {
      return errorBody(
        "not_authorized",
        "Only full administrators can revoke keys owned by someone else",
        403,
      );
    }
    apiKeys = apiKeys.map((k) => (k.key_id === params.keyId ? { ...k, revoked: true } : k));
    return new HttpResponse(null, { status: 204 });
  }),

  // --- Task 14 (Phase 5): the global auto-approve toggle -----------------
  // GET accepts ANY authenticated principal (routers/config.py's
  // `read_auto_approve` depends only on `require_principal`) — modeled here
  // as unconditional, since the mocks have no separate "unauthenticated"
  // concept. PUT is admin-only (`_require_admin_actor`), mirroring the same
  // `!identity.is_admin` check every other admin-only mutation above uses.

  http.get(`${API_BASE}/v1/config/auto-approve`, () =>
    HttpResponse.json({ auto_approve: autoApprove }),
  ),

  http.put(`${API_BASE}/v1/config/auto-approve`, async ({ request }) => {
    if (!allows("rules", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const body = (await request.json()) as { enabled?: boolean };
    autoApprove = body.enabled === true;
    return HttpResponse.json({ auto_approve: autoApprove });
  }),

  // TASK 10 REMOVAL: the deny-by-default posture GET/PUT pair and the
  // four per-permission access routes (GET/POST/PUT/DELETE) lived here. Both
  // backend route groups were deleted outright in Task 6 (the ordered
  // ruleset replaced them) —
  // see the `/v1/rules` handlers further below, which model their sole
  // replacement.

  // --- Task 16 (Phase 6): SCIM tokens and provisioning health -----------
  // The plaintext `scim_token` appears on the POST response ONLY. The GET's
  // item shape carries no secret field at all, mirroring the server's
  // allowlist model — so this mock cannot leak one even by accident.

  http.get(`${API_BASE}/v1/scim-tokens`, () => {
    if (!allows("scim_tokens", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json({ items: scimTokens });
  }),

  http.post(`${API_BASE}/v1/scim-tokens`, () => {
    if (!allows("scim_tokens", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const tokenId = `tok-${nextScimTokenId++}`;
    const record: ScimToken = {
      token_id: tokenId,
      created_at: "2026-08-12T10:00:00+00:00",
      created_by: identity.email,
      revoked: false,
      last_used: null,
      revoked_at: null,
    };
    scimTokens = [record, ...scimTokens];
    return HttpResponse.json(
      {
        token_id: record.token_id,
        created_at: record.created_at,
        scim_token: `scim_${tokenId}_mocksecret`,
      },
      { status: 201 },
    );
  }),

  http.delete(`${API_BASE}/v1/scim-tokens/:tokenId`, ({ params }) => {
    if (!allows("scim_tokens", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const record = scimTokens.find((t) => t.token_id === params.tokenId);
    if (!record || record.revoked) {
      return errorBody("not_found", "SCIM token not found or already revoked", 404);
    }
    scimTokens = scimTokens.map((t) =>
      t.token_id === params.tokenId
        ? { ...t, revoked: true, revoked_at: "2026-08-12T11:00:00+00:00" }
        : t,
    );
    return new HttpResponse(null, { status: 204 });
  }),

  // --- Task 16b: the two admin reads the policy editor needs ------------
  // Both are GET-only, for admins and `rules` or `workflows` readers, mirroring
  // the server.

  // `/v1/scim/groups`, NOT `/scim/v2/Groups` — the latter is inside the SCIM
  // token-only path space (`is_scim_path`) and an admin JWT cannot reach it.
  http.get(`${API_BASE}/v1/scim/groups`, () => {
    if (!allowsAny("rules", "workflows")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json({ items: SCIM_GROUPS, next_token: null });
  }),

  // The UNFILTERED authoring catalog. `provider` is optional here (unlike on
  // `/v1/roles`): one call carries every provider, so the policy dialog builds
  // its whole vocabulary without a request per provider.
  http.get(`${API_BASE}/v1/admin/permissions`, ({ request }) => {
    if (!allowsAny("rules", "workflows")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const provider = new URL(request.url).searchParams.get("provider");
    const items = provider
      ? ADMIN_PERMISSIONS.filter((p) => p.provider === provider)
      : ADMIN_PERMISSIONS;
    return HttpResponse.json({ items, next_token: null });
  }),

  // `/v1/scim/health`, NOT `/scim/health` — anything under `/scim/` is behind
  // the SCIM path-prefix guard and unreachable with an admin JWT.
  http.get(`${API_BASE}/v1/scim/health`, () => {
    if (!allows("scim_tokens", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json({
      ...SCIM_HEALTH,
      has_active_token: scimTokens.some((t) => !t.revoked),
    });
  }),

  // --- Manual account sync ------------------------------------------------
  // POST answers 202 and starts a 5-minute cooldown; a POST inside the window
  // is 409 `sync_cooldown` carrying the time the next request is allowed.
  http.get(`${API_BASE}/v1/admin/account-sync`, () => {
    if (!allows("account_sync", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json(accountSync);
  }),

  http.post(`${API_BASE}/v1/admin/account-sync`, () => {
    if (!allows("account_sync", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    if (accountSync.cooldown_until && Date.parse(accountSync.cooldown_until) > Date.now()) {
      return errorBody(
        "sync_cooldown",
        `A sync was requested recently; the next can run after ${accountSync.cooldown_until}`,
        409,
      );
    }
    const now = Date.now();
    const requestedAt = new Date(now).toISOString();
    const cooldownUntil = new Date(now + ACCOUNT_SYNC_COOLDOWN_MS).toISOString();
    accountSync = {
      ...accountSync,
      last_requested: { at: requestedAt, by: identity.email },
      cooldown_until: cooldownUntil,
    };
    return HttpResponse.json(
      { status: "queued", requested_at: requestedAt, cooldown_until: cooldownUntil },
      { status: 202 },
    );
  }),

  // --- Task 10: the ordered access-rules console --------------------------
  // Admin-only, same as `/v1/policies`. `PUT /v1/rules` is an OPTIMISTIC-
  // CONCURRENCY full replace: the body's `version` must equal the currently
  // stored one or the write is refused with `409 conflict` — modeling
  // `routers/rules.py`'s `RulesetVersionConflict` exactly, since Task 10's
  // whole Reload flow only exists to be exercised against a real conflict.
  // `principal.groups` goes OUT joined (scim_id + display_name + exists, via
  // the shared `joinGroups` above) and comes IN as bare scim_id strings —
  // the identical read/write asymmetry `/v1/policies` models for
  // `allowed_groups`.

  // The rule editor's team list, behind the same permission as reading the rules.
  http.get(`${API_BASE}/v1/github/team-catalog`, () => {
    if (!allows("rules", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json(GITHUB_TEAM_CATALOG);
  }),

  http.get(`${API_BASE}/v1/rules`, () => {
    if (!allows("rules", "read")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    return HttpResponse.json(ruleset);
  }),

  http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
    if (!allows("rules", "edit")) {
      return errorBody("not_authorized", "Administrator privileges are required", 403);
    }
    const body = (await request.json()) as {
      version: number;
      default_action: string;
      rules: RuleWrite[];
    };

    if (body.version !== ruleset.version) {
      return errorBody(
        "conflict",
        "Someone else saved a newer version of the ruleset",
        409,
      );
    }

    const rules: Rule[] = body.rules.map((rule, index) => ({
      // A brand-new rule (rule_id: null) is assigned a fresh id server-side;
      // an existing rule keeps its own.
      rule_id: rule.rule_id ?? `rule-new-${index}-${Date.now()}`,
      description: rule.description,
      providers: rule.providers,
      accounts: rule.accounts,
      permissions: rule.permissions,
      principal: {
        everyone: rule.principal.everyone,
        groups: joinGroups(rule.principal.groups),
        users: rule.principal.users,
      },
      action: rule.action,
      enabled: rule.enabled,
      created_at: "2026-08-19T10:00:00+00:00",
      updated_at: "2026-08-19T10:00:00+00:00",
      updated_by: identity.email,
      // Mirrors routers/rules.py's own PUT handler: forward agent_initiated
      // only when the request actually carried it (tri-state — see
      // api/types.ts's Rule.agent_initiated docblock), never default it in.
      ...(rule.agent_initiated !== null && rule.agent_initiated !== undefined
        ? { agent_initiated: rule.agent_initiated }
        : {}),
    }));

    ruleset = {
      version: ruleset.version + 1,
      default_action: body.default_action as "allow" | "deny",
      rules,
      updated_at: "2026-08-19T10:00:00+00:00",
      updated_by: identity.email,
    };
    return HttpResponse.json(ruleset);
  }),

  // --- Workflows ----------------------------------------------------------
  // Writes are stateless: a test that needs the next GET to change installs
  // its own handler.
  http.get(`${API_BASE}/v1/workflows`, () => {
    if (!allows("workflows", "read")) return forbidden();
    return HttpResponse.json({ items: WORKFLOWS, next_token: null });
  }),

  http.post(`${API_BASE}/v1/workflows`, async ({ request }) => {
    if (!allows("workflows", "edit")) return forbidden();
    const body = (await request.json()) as object;
    return HttpResponse.json({ ...WORKFLOWS[0], ...body, workflow_id: "wf-mock-new" }, { status: 201 });
  }),

  // Before `:id`, which would otherwise take "order" as a workflow id.
  http.put(`${API_BASE}/v1/workflows/order`, () => {
    if (!allows("workflows", "edit")) return forbidden();
    return HttpResponse.json({ items: WORKFLOWS, next_token: null });
  }),

  http.put(`${API_BASE}/v1/workflows/:id`, async ({ params, request }) => {
    if (!allows("workflows", "edit")) return forbidden();
    const body = (await request.json()) as object;
    return HttpResponse.json({ ...WORKFLOWS[0], ...body, workflow_id: params.id });
  }),

  http.delete(`${API_BASE}/v1/workflows/:id`, () => {
    if (!allows("workflows", "edit")) return forbidden();
    return new HttpResponse(null, { status: 204 });
  }),

  // --- Console roles ------------------------------------------------------
  // Check order mirrors src/security/console_roles.py: admin (403), then the
  // flag (404), then the body. A role holder must see 403, never "feature off".
  http.get(`${API_BASE}/v1/console-roles`, () => {
    if (!identity.is_admin) {
      return errorBody("not_authorized", "Only an administrator can manage console roles.", 403);
    }
    if (!consoleRolesEnabled) {
      return errorBody("feature_disabled", "Console roles are not enabled.", 404);
    }
    return HttpResponse.json(consoleRoles);
  }),

  http.put(`${API_BASE}/v1/console-roles`, async ({ request }) => {
    if (!identity.is_admin) {
      return errorBody("not_authorized", "Only an administrator can manage console roles.", 403);
    }
    if (!consoleRolesEnabled) {
      return errorBody("feature_disabled", "Console roles are not enabled.", 404);
    }
    // Same strictness as `_parse_put_body`: exactly {roles, version}, version a
    // non-negative integer (not a boolean), roles a list.
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return errorBody("invalid_request", "request body must be valid JSON", 400);
    }
    const keys = body !== null && typeof body === "object" ? Object.keys(body).sort() : [];
    if (
      body === null ||
      typeof body !== "object" ||
      Array.isArray(body) ||
      keys.length !== 2 ||
      keys[0] !== "roles" ||
      keys[1] !== "version"
    ) {
      return errorBody(
        "invalid_request",
        'request body must be exactly {"roles": [...], "version": <integer>}',
        400,
      );
    }
    const { roles, version } = body as { roles: unknown; version: unknown };
    if (typeof version !== "number" || !Number.isInteger(version) || version < 0) {
      return errorBody("invalid_request", "version must be a non-negative integer", 400);
    }
    if (!Array.isArray(roles)) {
      return errorBody("invalid_request", "roles must be a list", 400);
    }
    if (version !== consoleRoles.version) {
      return errorBody("conflict", "Someone else saved a newer version of the roles", 409);
    }
    consoleRoles = {
      ...consoleRoles,
      roles: roles as ConsoleRole[],
      version: consoleRoles.version + 1,
    };
    return HttpResponse.json(consoleRoles);
  }),

  // AWS sandbox leases: the four routes, defined in ./sandbox.
  ...makeSandboxHandlers({ apiBase: API_BASE, getIdentity: () => identity }),
];

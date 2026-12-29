// web/src/api/client.ts
import { ApiError } from "./ApiError";
import type {
  AccountSyncQueued,
  AccountSyncStatus,
  Account,
  AdminPermission,
  ApiKey,
  ApiKeyCreated,
  AuditEvent,
  ConsoleRole,
  ConsoleRolesDocument,
  CreateGitHubRequestBody,
  CreateGitHubTeamRequestBody,
  GitHubIdentity,
  GitHubRepositories,
  GitHubRequestCreated,
  GitHubTeamCatalog,
  GitHubTeams,
  Grant,
  Me,
  MyGitHubRequestsPage,
  Page,
  Provider,
  ProviderInfo,
  RequestDetail,
  RequestRecord,
  RequestStatus,
  Role,
  Ruleset,
  RulesetWrite,
  ScimGroup,
  ScimHealth,
  ScimToken,
  ScimTokenCreated,
  Workflow,
  WorkflowWrite,
} from "./types";
import type {
  AdminSandboxPage,
  CreateSandboxLeaseBody,
  MySandbox,
  SandboxLease,
} from "../features/sandbox/types";

export interface IdentitySettings {
  issuer: string;
  client_id: string;
  redirect: string;
  revision: string | null;
  issuers: string[];
  pending: { issuer: string; client_id: string; revision: string; verified: boolean } | null;
}

export interface IdentityDirectory {
  users: { id: string; email: string | null; name: string | null; active: boolean }[];
  groups: { id: string; name: string | null; members: string[] }[];
}

/**
 * `POST /v1/requests` body (routers/requests.py). `requester_email` is
 * admin-only — a non-admin naming anyone else is `403 not_authorized`; the
 * client passes it through unconditionally and lets the server decide.
 */
export interface CreateRequestBody {
  provider: Provider;
  account_id: string;
  role: string;
  justification: string;
  requester_email?: string;
  /**
   * Task 12. `routers/write_requests.py::CreateRequestBody.duration_hours` —
   * shape-only validated (an int, at least 1) server-side; the role-relative
   * ceiling is `core.requests.create_request`'s job. Omitted, never `null`,
   * when the requester chose "Role default".
   */
  duration_hours?: number;
}

/**
 * `POST /v1/requests`, `/approve`, `/deny` and `/v1/grants/{id}/revoke` all
 * return this same minimal shape today — just enough for callers to key a
 * cache invalidation and, for create, learn the new `request_id`. Neither
 * router document (nor this client) promises a richer body; if one is added
 * later, callers should re-fetch the full record via `getRequest`.
 */
export interface MutationResult {
  request_id: string;
  status: RequestStatus;
}

/**
 * `POST /v1/grants/{id}/revoke` for a pool-account (sandbox) grant: HTTP 202 with
 * `status: "revoke_queued"` ("accepted, not done yet" — the revoke runs on the
 * sandbox work queue). Every other grant is revoked synchronously and answers
 * a plain `MutationResult`.
 */
export interface RevokeQueuedResult {
  request_id: string;
  status: "revoke_queued";
}

export function isRevokeQueued(result: MutationResult | RevokeQueuedResult): result is RevokeQueuedResult {
  return result.status === "revoke_queued";
}

/**
 * `GET /v1/requests` parameters, exactly as `routers/requests.py` declares them.
 *
 * `from_date`/`to_date` are bare `YYYY-MM-DD` DAY STRINGS, not ISO instants —
 * the router validates them against `^\d{4}-\d{2}-\d{2}$` and compares them to
 * `created_at[:10]`. `to_date` is INCLUSIVE (`_within_dates` rejects only when
 * `created_at[:10] > to_date`), so pass the chosen end day verbatim; do not
 * add a day to make it half-open.
 *
 * `requester` is honored for admins and console `requests` viewers only —
 * anyone else's scope is forced to their own address and this value is
 * discarded server-side.
 */
export interface RequestFilters {
  status?: RequestStatus | "";
  provider?: Provider | "";
  requester?: string;
  account?: string;
  from_date?: string;
  to_date?: string;
  /** Page size (router MAX_LIMIT 100). Not part of the cursor fingerprint. */
  limit?: number;
}

/**
 * `GET /v1/grants` parameters. There is NO `q` — free-text search maps onto
 * `requester`/`account`. `active` defaults to `true` server-side, and
 * `active=false` is refused with `422 unsupported_filter` (use `/v1/requests`
 * with a status filter for historical grants).
 */
export interface GrantFilters {
  active?: boolean;
  provider?: Provider | "";
  requester?: string;
  account?: string;
}

/**
 * `GET /v1/audit` parameters. Admins and console `audit` viewers only (403
 * `not_authorized` otherwise).
 *
 * `from_date` and `to_date` are REQUIRED, inclusive `YYYY-MM-DD` day strings
 * spanning at most 31 days — a wider or inverted range is
 * `422 invalid_date_range`. `action` and `actor_type` are validated against
 * `src/core/audit.py`'s ACTIONS / ACTOR_TYPES; an unknown value is
 * `422 invalid_filter`. There is deliberately no `source` filter.
 */
export interface AuditFilters {
  from_date: string;
  to_date: string;
  actor?: string;
  action?: string;
  actor_type?: string;
  provider?: Provider | "";
}

/** `GET /v1/accounts` parameters — `search`, NOT `q`. Unpaginated: no `limit`. */
export interface AccountFilters {
  provider?: Provider | "";
  search?: string;
}

/**
 * Serialize params, dropping `undefined` / `null` / `""` so an untouched filter
 * never reaches the API as an empty constraint.
 *
 * `false` is deliberately KEPT: it is a real value, and swallowing it would make
 * the `active=false` → 422 path unreachable and silently turn the request into
 * the server's `active=true` default.
 */
export function buildQuery(
  params: Record<string, string | number | boolean | undefined | null>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, typeof value === "string" ? value : String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

/**
 * Client-side code for "the server answered 200 with something that is not the
 * documented contract".
 *
 * Deliberately NOT in the backend's vocabulary (`API_ERROR_CODES`): it can only
 * ever be minted here, so an operator seeing it knows the failure is between
 * the API and the browser — a proxy, a gateway, a truncated body — and not a
 * condition any router raised.
 */
export const INVALID_RESPONSE_CODE = "invalid_response";

/**
 * Build the malformed-response error. The path is named in the message so an
 * operator can tell "the API returned a malformed body" from "there are no
 * results", and the `x-request-id` header is carried through when present so
 * the failure is still joinable against CloudWatch.
 *
 * `status` stays the transport status the server actually sent (a 2xx — this is
 * only reachable after `response.ok`), so it is never confused with an error
 * status the API chose. `requestId` is null when the body was already consumed
 * upstream and the response is no longer in hand.
 */
function invalidResponse(
  path: string,
  detail: string,
  response?: { status: number; headers?: Headers },
): ApiError {
  return new ApiError({
    code: INVALID_RESPONSE_CODE,
    message: `Malformed response from ${path}: ${detail}`,
    requestId: response?.headers?.get("x-request-id") ?? null,
    status: response?.status ?? 200,
  });
}

/** Stable code for a client-side deadline. The outcome of the request is unknown. */
export const REQUEST_TIMEOUT_CODE = "request_timeout";

/** The application deadline for one request, covering headers AND the body read. */
export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;

export interface RequestOptions {
  /** Deadline for the whole exchange. Defaults to `DEFAULT_REQUEST_TIMEOUT_MS`. */
  timeoutMs?: number;
  /** Caller cancellation. Rejects with the signal's own reason, never `request_timeout`. */
  signal?: AbortSignal;
}

function requestTimeoutError(path: string, timeoutMs: number): ApiError {
  return new ApiError({
    code: REQUEST_TIMEOUT_CODE,
    message: `Request to ${path} timed out after ${timeoutMs} ms. The server may or may not have applied it.`,
    requestId: null,
    status: 0,
  });
}

/**
 * The single transport path for every verb. Combines the deadline and the
 * caller's signal into one AbortController and keeps the timer armed until
 * `read` has consumed the body, so a stalled body is bounded too. `finally`
 * clears the timer and detaches the caller listener on every outcome.
 *
 * A deadline fired by the timer rejects with `request_timeout`, even when the
 * abort surfaces as an AbortError from fetch or from a body read. Caller
 * cancellation rethrows the caller's own reason, so the two stay distinct.
 */
async function sendRequest<T>(
  fetchImpl: typeof fetch,
  baseUrl: string,
  path: string,
  init: { method: string; headers: Headers; body?: string },
  read: (response: Response, signal: AbortSignal) => Promise<T>,
  options: RequestOptions = {},
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const callerSignal = options.signal;
  const controller = new AbortController();
  let timedOut = false;
  const onCallerAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal?.aborted) controller.abort(callerSignal.reason);
  else callerSignal?.addEventListener("abort", onCallerAbort, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const response = await fetchImpl(`${baseUrl}${path}`, {
      ...init,
      credentials: "omit",
      signal: controller.signal,
    });
    if (!response.ok) throw await ApiError.fromResponse(response);
    return await read(response, controller.signal);
  } catch (error) {
    if (timedOut) throw requestTimeoutError(path, timeoutMs);
    if (callerSignal?.aborted) throw callerSignal.reason ?? error;
    throw error;
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  }
}

/**
 * Parse a 2xx body inside the deadline. An aborted read is a timeout or a
 * cancellation, so it is rethrown for `sendRequest` to classify rather than
 * reported as a malformed response.
 */
async function readJson<T>(response: Response, path: string, signal: AbortSignal): Promise<T> {
  try {
    return (await response.json()) as T;
  } catch (error) {
    if (signal.aborted) throw error;
    throw invalidResponse(path, "the response body is not valid JSON", response);
  }
}

export interface ApiClientOptions {
  baseUrl: string;
  /** Read lazily on every request so a silent renew is picked up automatically. */
  getAccessToken: () => string | null;
  fetchImpl?: typeof fetch;
}

/**
 * API client for the shipped v1 API.
 *
 * Phase 3b shipped this class read-only. Phase 4 adds exactly four write
 * methods — `createRequest`, `approveRequest`, `denyRequest`, `revokeGrant`
 * — each going through the private POST helper below, the ONE place a
 * non-GET method leaves this client. `readonly-guard.test.ts` enforces that
 * exact set: an allowlist of the four write method names, a bare-token count
 * of every reference to that helper off `this` (so aliasing one via
 * `.bind`/`.call` still moves the count), and a ban on any other file in
 * `src/` referencing `fetch`/`sendBeacon`/`XMLHttpRequest` at all. A fifth
 * write path — under any name, reached through any indirection — fails that
 * guard's build.
 *
 * Phase 5 widened the write surface twice more: Task 13 added `createApiKey`
 * (POST) and `revokeApiKey` (the new `delete` helper, for the 204-no-body
 * response `post` cannot parse). Task 14 adds `updateAutoApprove`, the first
 * method routed through a THIRD private transport helper, `put` — `PUT
 * /v1/config/auto-approve` DOES return a body on success, so `put` reuses
 * `post`'s JSON-parsing tail and differs only in HTTP method. All three
 * additions extended `readonly-guard.test.ts` and this file's own
 * `client.test.ts` allowlist in the same commit that added them — the
 * invariant is "every write funnels through one of these three named
 * helpers, and the allowlist enumerates them all", not "there are exactly
 * four".
 *
 * **Pagination contract.** `listRequests`/`listGrants`/`listAudit` take the
 * previous page's `next_token` as their second argument and return the response
 * envelope untouched. Two rules callers MUST honor:
 *
 * 1. Iterate until `next_token === null`. An empty `items` array is NOT a
 *    terminator — filtering happens after each DynamoDB page is read, so empty
 *    pages with live tokens are normal and expected.
 * 2. A `next_token` belongs to the query that minted it. Replaying one with any
 *    filter changed is `400 invalid_next_token`, so hold the filters identical
 *    for the whole iteration.
 */
export class ApiClient {
  private readonly baseUrl: string;
  private readonly getAccessToken: () => string | null;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ApiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.getAccessToken = options.getAccessToken;
    this.fetchImpl = options.fetchImpl ?? ((...args) => fetch(...args));
  }

  getIdentity(): Promise<IdentitySettings> {
    return this.get<IdentitySettings>("/v1/identity");
  }

  getDirectory(): Promise<IdentityDirectory> {
    return this.get<IdentityDirectory>("/v1/identity/directory");
  }

  updateIdentity(input:
    | { action: "test"; issuer: string; client_id: string; client_secret: string }
    | { action: "activate"; revision: string; current: string | null }
    | { action: "reset"; current: string; confirm: "RESTORE" }
  ): Promise<{ url?: string; ok?: boolean }> {
    const { action, ...body } = input;
    return this.post(`/v1/identity/${action}`, body);
  }

  private async get<T>(path: string, options?: RequestOptions): Promise<T> {
    const headers = new Headers({ accept: "application/json" });
    const token = this.getAccessToken();
    if (token) headers.set("authorization", `Bearer ${token}`);

    return sendRequest(
      this.fetchImpl,
      this.baseUrl,
      path,
      { method: "GET", headers },
      (response, signal) => readJson<T>(response, path, signal),
      options,
    );
  }

  /**
   * The one and only place a non-GET method leaves this client (Phase 4's
   * write surface). Mirrors `get`'s error handling exactly: same header
   * construction, same `ApiError.fromResponse` on a non-2xx status, same
   * malformed-JSON guard on a 2xx that will not parse.
   *
   * `extraHeaders` exists solely for `createRequest`'s `Idempotency-Key` —
   * every other write method calls this with no third argument.
   */
  private async post<T>(
    path: string,
    body: unknown,
    extraHeaders?: Record<string, string>,
    options?: RequestOptions,
  ): Promise<T> {
    const headers = new Headers({
      accept: "application/json",
      "content-type": "application/json",
    });
    const token = this.getAccessToken();
    if (token) headers.set("authorization", `Bearer ${token}`);
    if (extraHeaders) {
      for (const [key, value] of Object.entries(extraHeaders)) headers.set(key, value);
    }

    return sendRequest(
      this.fetchImpl,
      this.baseUrl,
      path,
      { method: "POST", headers, body: JSON.stringify(body) },
      (response, signal) => readJson<T>(response, path, signal),
      options,
    );
  }

  /**
   * The PUT counterpart to `post` — `PUT /v1/config/auto-approve` (Task 14) is
   * the one write path that must use the PUT verb rather than POST. It DOES
   * return a body on success (`AutoApproveResponse`, the same
   * `{auto_approve: bool}` shape the GET returns — see routers/config.py's
   * `update_auto_approve`), so unlike `delete` this reuses `post`'s exact
   * JSON-parsing tail; only the method line differs.
   */
  private async put<T>(path: string, body: unknown, options?: RequestOptions): Promise<T> {
    const headers = new Headers({
      accept: "application/json",
      "content-type": "application/json",
    });
    const token = this.getAccessToken();
    if (token) headers.set("authorization", `Bearer ${token}`);

    return sendRequest(
      this.fetchImpl,
      this.baseUrl,
      path,
      { method: "PUT", headers, body: JSON.stringify(body) },
      (response, signal) => readJson<T>(response, path, signal),
      options,
    );
  }

  /**
   * The DELETE counterpart to `post` — `DELETE /v1/api-keys/{key_id}` is the
   * one write path whose success response is `204 No Content` with NO body,
   * so it cannot reuse `post`'s unconditional `response.json()` (that would
   * throw `invalidResponse` on every successful revoke). Mirrors `post`'s
   * error handling exactly: same headers, same `ApiError.fromResponse` on a
   * non-2xx status. A non-2xx DELETE may still carry a JSON error body (404
   * `not_found`), which `ApiError.fromResponse` already parses on its own.
   */
  private async delete(path: string, options?: RequestOptions): Promise<void> {
    const headers = new Headers({ accept: "application/json" });
    const token = this.getAccessToken();
    if (token) headers.set("authorization", `Bearer ${token}`);

    await sendRequest(
      this.fetchImpl,
      this.baseUrl,
      path,
      { method: "DELETE", headers },
      async () => undefined,
      options,
    );
  }

  /**
   * Form-encoded POST with NO Authorization header. The OAuth token and
   * revocation endpoints only.
   *
   * PUBLIC, unlike the four private transport helpers above, because
   * `auth/oauthClient.ts` calls it from outside this class. That is deliberate
   * and is what keeps the readonly-guard's "only client.ts issues a network
   * request" rule intact with NO exemption: the login handshake's HTTP still
   * happens here, and only the protocol logic lives in the auth module.
   *
   * It never calls `this.getAccessToken()`. Its two endpoints authenticate by
   * the credential in the BODY (`code` + `code_verifier`, or `refresh_token`)
   * and are reached precisely when no valid access token exists — coupling the
   * login path to the state login produces would be backwards.
   *
   * `URLSearchParams` as the body sets `application/x-www-form-urlencoded`
   * with correct percent-encoding, which is what FastAPI's `await
   * request.form()` parses on the other end.
   */
  async postForm<T>(
    path: string,
    fields: Record<string, string>,
    options?: RequestOptions,
  ): Promise<T> {
    return sendRequest(
      this.fetchImpl,
      this.baseUrl,
      path,
      {
        method: "POST",
        headers: new Headers({
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
        }),
        body: new URLSearchParams(fields).toString(),
      },
      (response, signal) => readJson<T>(response, path, signal),
      options,
    );
  }

  /**
   * Return a list response faithfully, validating the envelope rather than
   * defaulting it.
   *
   * A missing/null `next_token` IS normalized to null — that is a real,
   * documented case (the last page). But a missing or non-array `items` is NOT
   * defaulted to `[]`: that would fabricate `{items: [], next_token: null}`,
   * which is byte-for-byte indistinguishable from "no results, iteration
   * complete". Manufacturing a TERMINAL page out of a malformed body is the
   * exact silently-lose-data failure this client exists to prevent, so a body
   * that is not the envelope throws instead.
   *
   * A LEGITIMATE `{items: [], next_token: "t"}` still passes through untouched,
   * token intact — empty pages with live tokens are normal (see the class
   * docstring and every router's `_LIST_DESCRIPTION`).
   */
  private async getPage<T>(path: string): Promise<Page<T>> {
    const raw = await this.get<unknown>(path);
    if (typeof raw !== "object" || raw === null) {
      throw invalidResponse(path, "the response body is not an object");
    }
    const envelope = raw as Partial<Page<T>>;
    if (!Array.isArray(envelope.items)) {
      throw invalidResponse(path, "the response body has no `items` array");
    }
    return { items: envelope.items, next_token: envelope.next_token ?? null };
  }

  getMe(): Promise<Me> {
    return this.get<Me>("/v1/me");
  }

  listRequests(
    filters: RequestFilters,
    nextToken?: string | null,
  ): Promise<Page<RequestRecord>> {
    return this.getPage<RequestRecord>(
      `/v1/requests${buildQuery({ ...filters, next_token: nextToken })}`,
    );
  }

  /** `GET /v1/requests/{id}` → `{request, audit_timeline}` (schemas.py RequestDetail). */
  getRequest(id: string): Promise<RequestDetail> {
    return this.get<RequestDetail>(`/v1/requests/${encodeURIComponent(id)}`);
  }

  listGrants(filters: GrantFilters, nextToken?: string | null): Promise<Page<Grant>> {
    return this.getPage<Grant>(`/v1/grants${buildQuery({ ...filters, next_token: nextToken })}`);
  }

  listAudit(filters: AuditFilters, nextToken?: string | null): Promise<Page<AuditEvent>> {
    return this.getPage<AuditEvent>(`/v1/audit${buildQuery({ ...filters, next_token: nextToken })}`);
  }

  /** Unpaginated: `next_token` is always null (accounts.py returns the full set). */
  listAccounts(filters: AccountFilters = {}): Promise<Page<Account>> {
    return this.getPage<Account>(`/v1/accounts${buildQuery({ ...filters })}`);
  }

  listProviders(scope?: "all"): Promise<{ items: ProviderInfo[] }> {
    return this.get<{ items: ProviderInfo[] }>(`/v1/providers${buildQuery({ scope })}`);
  }

  /**
   * Unpaginated. `provider` is REQUIRED — omitting it is a 422 from FastAPI.
   *
   * `account` is OPTIONAL but load-bearing: `evaluate_ruleset` (policies.py)
   * treats a blank account_id as matching ONLY wildcard (`accounts == ["*"]`)
   * rules, so omitting it here hides every account-scoped allow rule and lets
   * account-scoped deny rules through undetected until submit. Callers that
   * already know the target account (the "New request" role picker) MUST
   * pass it; omitting it reproduces the exact prior URL via `buildQuery`
   * dropping `undefined`.
   */
  listRoles(provider: Provider, account?: string): Promise<Page<Role>> {
    return this.getPage<Role>(`/v1/roles${buildQuery({ provider, account })}`);
  }

  /**
   * `POST /v1/requests`. The `Idempotency-Key` header is REQUIRED by the
   * server — missing or blank is `400 missing_idempotency_key` and core is
   * never called. Always returns 201, even on an idempotent replay.
   *
   * `idempotencyKey` is a separate positional argument, not a body field: the
   * caller (a mutation hook, ultimately a Task 9 form) generates it once per
   * submit attempt and must reuse the exact same value on any retry of that
   * attempt — see `lib/idempotency.ts`. This client never mints one itself.
   */
  createRequest(body: CreateRequestBody, idempotencyKey: string): Promise<MutationResult> {
    return this.post<MutationResult>("/v1/requests", body, {
      "Idempotency-Key": idempotencyKey,
    });
  }

  /**
   * `GET /v1/github/identity`. The GitHub login each organization resolves for
   * the signed-in person. With the web flag off the server answers 409
   * `github_confirm_in_slack` (or 503 `github_intake_paused`); callers treat any
   * failure as "not available".
   */
  getGitHubIdentity(): Promise<GitHubIdentity> {
    return this.get<GitHubIdentity>("/v1/github/identity");
  }

  /** `GET /v1/github/repositories`. The published catalog; `writable`/`archived` are carried, not filtered. */
  listGitHubRepositories(): Promise<GitHubRepositories> {
    return this.get<GitHubRepositories>("/v1/github/repositories");
  }

  /** `GET /v1/github/teams`. The teams the signed-in person may ask for; served only while team requests are on. */
  getGitHubTeams(): Promise<GitHubTeams> {
    return this.get<GitHubTeams>("/v1/github/teams");
  }

  /** `GET /v1/github/team-catalog`. Every published team, for whoever may read the access rules. */
  getGitHubTeamCatalog(): Promise<GitHubTeamCatalog> {
    return this.get<GitHubTeamCatalog>("/v1/github/team-catalog");
  }

  /**
   * `POST /v1/github/requests`. `Idempotency-Key` must match
   * `^[A-Za-z0-9_-]{16,128}$`; the caller mints it once per submission attempt
   * and reuses it across retries. 201 new, 200 replay.
   */
  createGitHubRequest(
    body: CreateGitHubRequestBody | CreateGitHubTeamRequestBody,
    idempotencyKey: string): Promise<GitHubRequestCreated> {
    return this.post<GitHubRequestCreated>("/v1/github/requests", body, {
      "Idempotency-Key": idempotencyKey,
    });
  }

  /** `GET /v1/github/requests?limit=N`, the signed-in person's own requests, newest first. */
  listMyGitHubRequests(limit = 20): Promise<MyGitHubRequestsPage> {
    return this.get<MyGitHubRequestsPage>(`/v1/github/requests${buildQuery({ limit })}`);
  }

  /** `POST /v1/requests/{id}/approve`. No body. 200; 403/404/409/503 map to ApiError. */
  approveRequest(requestId: string): Promise<MutationResult> {
    return this.post<MutationResult>(`/v1/requests/${encodeURIComponent(requestId)}/approve`, {});
  }

  /**
   * `POST /v1/requests/{id}/deny`. `reason` is required, non-blank, ≤2000
   * chars server-side — this client passes it through unvalidated; the
   * server's `422`/`400` is the source of truth, not client-side policy.
   */
  denyRequest(requestId: string, reason: string): Promise<MutationResult> {
    return this.post<MutationResult>(`/v1/requests/${encodeURIComponent(requestId)}/deny`, {
      reason,
    });
  }

  /**
   * `POST /v1/grants/{request_id}/revoke`. There is no separate grant id —
   * `{id}` here is the SAME `request_id` used everywhere else. `reason` is
   * optional: an absent one is sent as `{}`, never `{reason: undefined}`
   * (which would serialize identically via JSON.stringify, but is written
   * explicitly so the omission is visible at the call site and in tests).
   */
  revokeGrant(requestId: string, reason?: string): Promise<MutationResult | RevokeQueuedResult> {
    const body = reason === undefined ? {} : { reason };
    return this.post<MutationResult | RevokeQueuedResult>(`/v1/grants/${encodeURIComponent(requestId)}/revoke`, body);
  }

  /**
   * `GET /v1/api-keys`. Human-admin-only (`routers/api_keys.py`'s
   * `_require_human_admin` 403s an `api_key` principal before an `is_admin`
   * check even runs) — `403 not_authorized` for anyone else. Unpaginated: the
   * router returns the full set in one `{api_keys: [...]}` envelope, not the
   * `{items, next_token}` shape every other list endpoint uses, so this does
   * NOT go through `getPage`.
   */
  listApiKeys(): Promise<ApiKey[]> {
    return this.get<{ api_keys: ApiKey[] }>("/v1/api-keys").then((body) => body.api_keys);
  }

  /**
   * `POST /v1/api-keys`. `api_key` (the `cab_...` plaintext) is present on
   * THIS response ONLY — never again, not even from `listApiKeys` — so the
   * caller must treat the returned value as a once-only secret. `400
   * invalid_scope` for a scope outside the shipped vocabulary; malformed
   * `owner_email` is a pydantic `422`, not a 400 (see `ApiErrorCode`).
   */
  createApiKey(body: { owner_email: string; scopes: string[] }): Promise<ApiKeyCreated> {
    return this.post<ApiKeyCreated>("/v1/api-keys", body);
  }

  /**
   * `DELETE /v1/api-keys/{key_id}` — 204 on success, `404 not_found` for an
   * unknown or already-revoked key id (revoke is not idempotent-2xx the way
   * the other writes are).
   */
  revokeApiKey(keyId: string): Promise<void> {
    return this.delete(`/v1/api-keys/${encodeURIComponent(keyId)}`);
  }

  /**
   * `GET /v1/config/auto-approve` — ANY authenticated principal (human or
   * key), not admin-gated: `routers/config.py`'s `read_auto_approve` depends
   * only on `require_principal`. `{auto_approve: bool}` is the only field.
   */
  getAutoApprove(): Promise<{ auto_approve: boolean }> {
    return this.get<{ auto_approve: boolean }>("/v1/config/auto-approve");
  }

  /**
   * `PUT /v1/config/auto-approve`. Admin only — `_require_admin_actor` 403s a
   * non-admin human or a key lacking `approvals:write` before
   * `update_auto_approve`'s body runs. Echoes the just-written value back in
   * the same `{auto_approve: bool}` shape the GET returns.
   */
  updateAutoApprove(enabled: boolean): Promise<{ auto_approve: boolean }> {
    return this.put<{ auto_approve: boolean }>("/v1/config/auto-approve", { enabled });
  }

  // TASK 10 REMOVAL: the six per-permission-access-model read/write methods
  // lived here — the deny-by-default posture GET/PUT pair, and the
  // per-permission LIST/CREATE/UPDATE/DELETE quartet. Task 6 deleted their
  // backend routes outright (neither the posture endpoint nor the
  // per-permission list endpoint exist any more — the ordered ruleset
  // replaced them); Task 10 deletes these client-side leftovers in the same
  // commit that deletes their only consumer (the per-permission policy
  // table and its dialog), replacing them with the ordered ruleset's
  // `getRuleset`/`updateRuleset` below.
  //
  // TRIPWIRE ARITHMETIC (readonly-guard.test.ts / client.test.ts), verified
  // against this edited file, not assumed: the write-method allowlist drops
  // 17 -> 13 (the per-permission CREATE/UPDATE/DELETE and the posture write
  // all matched the verb regex and are removed). `this.post` drops 8 -> 7
  // (the per-permission CREATE alone used it). `this.put` drops 6 -> 4 — TWO
  // removed, not one: the per-permission UPDATE AND the posture write both
  // routed through `put`. That mismatch (allowlist -4, this.put -2) is
  // expected and mirrors the asymmetry Task 11's own extension comment
  // called out in the other direction. `this.delete` drops 4 -> 3 (the
  // per-permission DELETE alone). The per-permission LIST and the posture
  // READ were GETs that moved only the exact-property-set backstop, never
  // the allowlist or a transport tripwire — removing them moves that same
  // backstop back down, nothing else.

  /**
   * `GET /v1/scim-tokens`. Admin-only. The item model (`ScimToken`) carries no
   * secret field of any kind — the plaintext is returned by
   * `createScimToken` alone and is never re-served here.
   */
  listScimTokens(): Promise<ScimToken[]> {
    return this.get<{ items: ScimToken[] }>("/v1/scim-tokens").then((body) => body.items);
  }

  /**
   * `POST /v1/scim-tokens` — 201. HUMAN admin only: an API key holding
   * `approvals:write` reports `is_admin: true`, so the router checks
   * `actor_type` FIRST and 403s a key outright, since a SCIM token grants full
   * directory write over `/scim/*` — strictly wider than anything the key
   * itself holds.
   *
   * `scim_token` (the `scim_...` plaintext) is present on THIS response ONLY,
   * never again from any endpoint, so the caller must treat it as a once-only
   * secret and must not persist it into any longer-lived cache.
   */
  createScimToken(): Promise<ScimTokenCreated> {
    return this.post<ScimTokenCreated>("/v1/scim-tokens", {});
  }

  /**
   * `DELETE /v1/scim-tokens/{token_id}` — 204, or `404 not_found` for an
   * unknown OR already-revoked token (the underlying revoke is idempotent and
   * returns false for both; the router reports 404 so an admin never believes
   * they shut down a credential they did not).
   */
  revokeScimToken(tokenId: string): Promise<void> {
    return this.delete(`/v1/scim-tokens/${encodeURIComponent(tokenId)}`);
  }

  /**
   * `GET /v1/scim/health` — note the path: `/v1/scim/health`, NOT
   * `/scim/health`. The SCIM path-prefix guard (`src/api/scim/auth.py`'s
   * `is_scim_path`) 401s any non-SCIM credential on anything under `/scim/`,
   * so a health route there would be unreachable by the very admin it exists
   * for and would require a provisioning token to read.
   */
  getScimHealth(): Promise<ScimHealth> {
    return this.get<ScimHealth>("/v1/scim/health");
  }

  /**
   * `GET /v1/admin/account-sync` (manual account sync). Admin-only, read-only:
   * the last request, its cooldown and each provider's latest outcome.
   */
  getAccountSyncStatus(): Promise<AccountSyncStatus> {
    return this.get<AccountSyncStatus>("/v1/admin/account-sync");
  }

  /**
   * `POST /v1/admin/account-sync` (manual account sync). Admin-only. 202 with
   * `{status, requested_at, cooldown_until}`; 409 `sync_cooldown` while a
   * previous request is still cooling down.
   */
  createAccountSync(): Promise<AccountSyncQueued> {
    return this.post<AccountSyncQueued>("/v1/admin/account-sync", {});
  }

  /**
   * `GET /v1/scim/groups` (Task 16b). Read-only; admins and console `rules` or
   * `workflows` readers.
   *
   * THE POINT: a policy stores `scim_id`s and displays NAMES. Without this
   * route the SPA could only learn a name from a policy that already
   * referenced the group, so an admin could never author the FIRST policy for
   * one. `/scim/v2/Groups` cannot serve this — it is inside the SCIM
   * token-only path space (`is_scim_path`) and 401s an admin JWT.
   *
   * Returns only LIVE groups. A dangling id a rule or (formerly) a policy
   * still references is absent here by design; `getRuleset` reports that id
   * with `exists: false`, and the dialog re-adds it for that one rule.
   */
  listScimGroups(): Promise<Page<ScimGroup>> {
    return this.getPage<ScimGroup>("/v1/scim/groups");
  }

  /**
   * `GET /v1/admin/permissions` (Task 16b). Admins and console `rules` or
   * `workflows` readers. The UNFILTERED policy-authoring catalog, across EVERY provider in one call.
   *
   * NOT `listRoles`. That reads `GET /v1/roles`, which is eligibility-filtered
   * (Task 11) against the caller and, once chosen, the target account —
   * correct there, because it feeds a REQUEST picker — wrong here: a
   * policy editor sourced from it would make a permission un-policyable the
   * moment the admin themselves became ineligible for it. The two must stay
   * separate methods against separate routes, which is why this one does not
   * take a provider and does not reuse `Role`.
   */
  listAdminPermissions(): Promise<Page<AdminPermission>> {
    return this.getPage<AdminPermission>("/v1/admin/permissions");
  }

  /**
   * `GET /v1/workflows` (Task 11). Admins and console `workflows` viewers.
   * Returns the standard
   * `{items, next_token}` envelope, but `next_token` is ALWAYS null —
   * `list_workflows()` is a full, unpaginated scan (the table holds ordered
   * rules, tens of rows, not pages), and the router says so explicitly. The
   * envelope is honored anyway (via `getPage`) so a future paginated version
   * needs no client change — but callers must not assume this can ever
   * return a partial view: `useWorkflows` relies on every row being present
   * so the reorder controls can send the FULL ordered id list Ruling 26
   * requires.
   */
  listWorkflows(): Promise<Page<Workflow>> {
    return this.getPage<Workflow>("/v1/workflows");
  }

  /**
   * `POST /v1/workflows` — 201, or `409 conflict` if a workflow already
   * exists with this exact (case-insensitive, trimmed) name, in which case
   * the caller must PUT instead (`put_workflow` is an upsert with no
   * conflict detection of its own, so the router reads before it writes).
   */
  createWorkflow(body: WorkflowWrite): Promise<Workflow> {
    return this.post<Workflow>("/v1/workflows", body);
  }

  /**
   * `PUT /v1/workflows/{workflow_id}` — a full REPLACE, not a patch. `404
   * not_found` for an unknown id. Sending only the changed field(s) would
   * clear every omitted one: `core.workflows` rejects an empty `conditions`
   * map outright, so a partial body is a 400 at best and, if it happened to
   * validate, a rule that now matches far more than the admin intended.
   */
  updateWorkflow(workflowId: string, body: WorkflowWrite): Promise<Workflow> {
    return this.put<Workflow>(`/v1/workflows/${encodeURIComponent(workflowId)}`, body);
  }

  /**
   * `DELETE /v1/workflows/{workflow_id}` — 204, or `404 not_found` for an
   * unknown id. The router reports 404 rather than a cheerful 204 so an
   * admin never believes they removed a rule that in fact still
   * auto-approves requests under a different id.
   */
  deleteWorkflow(workflowId: string): Promise<void> {
    return this.delete(`/v1/workflows/${encodeURIComponent(workflowId)}`);
  }

  /**
   * `PUT /v1/workflows/order` — reorders every stored rule by PRECEDENCE.
   *
   * `workflowIds` MUST name every stored row (Ruling 26): `reorder_workflows`
   * rejects a partial list with a 400, server-side, because the UI is the
   * only caller and always holds the full set via `listWorkflows`. The
   * ARRAY ORDER is the payload — it IS the new precedence — so this must
   * never sort, dedupe, or set-ify it on the way out; doing so would
   * silently scramble which rule wins.
   */
  reorderWorkflows(workflowIds: string[]): Promise<Page<Workflow>> {
    return this.put<Page<Workflow>>("/v1/workflows/order", { workflow_ids: workflowIds });
  }

  /**
   * `GET /v1/rules` (Task 9). Admin-only (`AdminPrincipal`). Returns the
   * whole ordered ruleset document in one call — there is no per-rule GET,
   * deliberately: `routers/rules.py`'s module docstring says ordering is the
   * whole point, and the console always needs the full precedence list to
   * render or edit it. A fresh/pre-migration deployment with no stored
   * document returns `{version: 0, default_action: "deny", rules: []}`
   * rather than a 404, so the console always has something to render.
   */
  getRuleset(): Promise<Ruleset> {
    return this.get<Ruleset>("/v1/rules");
  }

  /**
   * `PUT /v1/rules`. A full REPLACE of the ordered document — add, edit,
   * delete, reorder, and the `default_action` posture all commit atomically
   * through this one call, never a per-rule PATCH.
   *
   * `body.version` is the optimistic-concurrency token: it MUST be the
   * `version` the caller's last `getRuleset()` returned. If the stored
   * document has moved on since, the server responds `409 conflict`
   * (`RulesetVersionConflict`) rather than silently overwriting a concurrent
   * edit — the caller must reload and re-apply, not retry blindly.
   * `version: 0` means "create the document" (`expected_version=body.version
   * or None` on the server).
   *
   * Named `updateRuleset`, not `saveRuleset`, so it lands in
   * `readonly-guard.test.ts`'s write-verb allowlist rather than evading it by
   * name — see `ApiProvider.tsx`'s `useApiBaseUrl` docblock for why "chosen
   * because it evades the guard" is rejected as a design choice elsewhere in
   * this file.
   */
  updateRuleset(body: RulesetWrite): Promise<Ruleset> {
    return this.put<Ruleset>("/v1/rules", body);
  }

  // --- Console roles (src/security/console_roles.py) -------------------------

  /** `GET /v1/console-roles`. `404 feature_disabled` means the feature is off. */
  getConsoleRoles(): Promise<ConsoleRolesDocument> {
    return this.get<ConsoleRolesDocument>("/v1/console-roles");
  }

  /**
   * `PUT /v1/console-roles`: whole-document replace. `version` must be the one
   * the last read returned; a stale one is `409 conflict`.
   */
  updateConsoleRoles(body: {
    roles: ConsoleRole[];
    version: number;
  }): Promise<ConsoleRolesDocument> {
    return this.put<ConsoleRolesDocument>("/v1/console-roles", {
      // The server rejects any other key, so a caller handing over a full
      // document must not leak its extra fields.
      roles: body.roles,
      version: body.version,
    });
  }

  // --- AWS sandbox leases (routers/sandbox.py) -------------------------

  /**
   * `GET /v1/sandbox/leases/mine`: the caller's lease (or null), their teams
   * (null = the directory could not be read, never an empty list), the displayed
   * terms and whether new requests are open. Signed-in people in the console
   * only: `403 sandbox_requires_human` for an API key or an agent; `503
   * transient` (with `Retry-After`) when a read behind it is throttled.
   */
  getMySandbox(): Promise<MySandbox> {
    return this.get<MySandbox>("/v1/sandbox/leases/mine");
  }

  /**
   * `POST /v1/sandbox/leases`. Answers 202 with the new lease (status
   * `requested`; provisioning is asynchronous). `Idempotency-Key` is REQUIRED:
   * missing or blank is `400 missing_idempotency_key`, over 200 characters is
   * `400 invalid_idempotency_key`. Like `createRequest`, the caller mints one key
   * per submit attempt and reuses it on a retry of that attempt.
   *
   * Other errors: `422 policy_violation` (lane paused, no team, bad Jira ref,
   * blank justification, not eligible), `409 invalid_state` (the caller already
   * has a sandbox), `409 idempotency_conflict` (same key, different body),
   * `403 sandbox_requires_human`, `503 transient`.
   */
  createSandboxLease(body: CreateSandboxLeaseBody, idempotencyKey: string): Promise<SandboxLease> {
    return this.post<SandboxLease>("/v1/sandbox/leases", body, {
      "Idempotency-Key": idempotencyKey,
    });
  }

  /**
   * `POST /v1/sandbox/leases/{id}/extend`. The server reads no body (the `{}`
   * is only there so the request is well-formed JSON) and answers 202 with the
   * lease, now carrying a pending `extension`. `Idempotency-Key` is REQUIRED,
   * as for `createSandboxLease`.
   *
   * Errors: `404 not_found` (unknown or not the caller's lease, the same
   * response by construction), `409 invalid_state` (not active, or already
   * extended), `403 sandbox_requires_human`, `503 transient`.
   */
  createSandboxExtension(leaseId: string, idempotencyKey: string): Promise<SandboxLease> {
    return this.post<SandboxLease>(
      `/v1/sandbox/leases/${encodeURIComponent(leaseId)}/extend`,
      {},
      { "Idempotency-Key": idempotencyKey },
    );
  }

  /**
   * `GET /v1/admin/sandbox/leases`: every lease, newest first, plus pool health.
   * Admins and console `sandboxes` viewers only (`403 not_authorized`).
   * `next_token` is opaque; a token the
   * server cannot decode is `400 invalid_next_token`.
   */
  listSandboxLeases(nextToken?: string): Promise<AdminSandboxPage> {
    return this.get<AdminSandboxPage>(
      `/v1/admin/sandbox/leases${buildQuery({ next_token: nextToken })}`,
    );
  }
}

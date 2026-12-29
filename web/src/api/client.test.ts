// web/src/api/client.test.ts
//
// The executable form of the SHIPPED Phase 3a contract. Every field name and
// query parameter asserted here was read out of `src/api/schemas.py` and
// `src/api/routers/*.py`, not out of the plan — where the two disagreed, the
// source won. The reconciliation and its two later corrections are in commits
// 0334319, f02d6f0 and af44a4c; `web/README.md` §6 carries the resulting contract.
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, buildQuery, isRevokeQueued } from "./client";
import type { RequestOptions } from "./client";
import { ApiError } from "./ApiError";

const BASE = "https://api.test";
const server = setupServer();

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function client(token: string | null = "tok-123") {
  return new ApiClient({ baseUrl: BASE, getAccessToken: () => token });
}

/** `GET /v1/me` returns Identity — THREE fields (schemas.py Identity). */
const IDENTITY = { email: "a@example.org", actor_type: "user", is_admin: false };

/**
 * Await a call that MUST reject with an ApiError, returning it narrowed.
 *
 * `.catch((e) => e as ApiError)` would widen the result to `T | ApiError` and,
 * worse, pass silently if the call unexpectedly SUCCEEDED. This fails loudly.
 */
async function expectApiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    return error as ApiError;
  }
  throw new Error("Expected the request to reject with an ApiError, but it resolved");
}

describe("buildQuery", () => {
  it("omits undefined, null, and empty-string params so the API sees no empty filters", () => {
    expect(buildQuery({ status: "pending", provider: "", requester: undefined, x: null })).toBe(
      "?status=pending",
    );
  });

  it("serializes booleans and encodes values", () => {
    expect(buildQuery({ active: true, account: "a b&c" })).toBe("?active=true&account=a+b%26c");
  });

  it("keeps a false boolean rather than dropping it, so active=false reaches the API", () => {
    // Only `""`/null/undefined are "unset". `false` is a real value: the API's
    // 422 unsupported_filter path (grants.py) is unreachable if it is swallowed.
    expect(buildQuery({ active: false })).toBe("?active=false");
  });

  it("returns an empty string when nothing survives filtering", () => {
    expect(buildQuery({ a: "", b: undefined })).toBe("");
  });
});

describe("ApiClient auth", () => {
  it("sends the bearer token from getAccessToken on every call", async () => {
    let seen: string | null = null;
    server.use(
      http.get(`${BASE}/v1/me`, ({ request }) => {
        seen = request.headers.get("authorization");
        return HttpResponse.json(IDENTITY);
      }),
    );
    const me = await client("tok-abc").getMe();
    expect(seen).toBe("Bearer tok-abc");
    expect(me.is_admin).toBe(false);
    expect(me.actor_type).toBe("user");
  });

  it("re-reads the token each call so a silent renew is picked up without reconstruction", async () => {
    const tokens = ["first", "second"];
    const seen: Array<string | null> = [];
    server.use(
      http.get(`${BASE}/v1/me`, ({ request }) => {
        seen.push(request.headers.get("authorization"));
        return HttpResponse.json(IDENTITY);
      }),
    );
    const api = new ApiClient({ baseUrl: BASE, getAccessToken: () => tokens.shift() ?? null });
    await api.getMe();
    await api.getMe();
    expect(seen).toEqual(["Bearer first", "Bearer second"]);
  });

  it("omits the Authorization header entirely when there is no token", async () => {
    let seen: string | null = "unset";
    server.use(
      http.get(`${BASE}/v1/me`, ({ request }) => {
        seen = request.headers.get("authorization");
        return HttpResponse.json(IDENTITY);
      }),
    );
    await client(null).getMe();
    expect(seen).toBeNull();
  });
});

describe("ApiClient error handling", () => {
  it("throws ApiError carrying code, message, and request_id from the envelope", async () => {
    // `not_authorized` is the SHIPPED 403 code (errors.py ERROR_STATUS /
    // app.py HTTP_EXCEPTION_CODES). There is no `forbidden`.
    server.use(
      http.get(`${BASE}/v1/audit`, () =>
        HttpResponse.json(
          {
            code: "not_authorized",
            message: "Administrator privileges are required",
            request_id: "req-77",
          },
          { status: 403 },
        ),
      ),
    );
    const error = await expectApiError(client().listAudit({ from_date: "2026-08-01", to_date: "2026-08-07" }));
    expect(error).toBeInstanceOf(ApiError);
    expect(error.code).toBe("not_authorized");
    expect(error.message).toBe("Administrator privileges are required");
    expect(error.requestId).toBe("req-77");
    expect(error.status).toBe(403);
  });

  it("flags 401 as an auth error so the UI can send the user back to sign-in", async () => {
    server.use(http.get(`${BASE}/v1/me`, () => new HttpResponse(null, { status: 401 })));
    const error = await expectApiError(client().getMe());
    expect(error.isAuthError).toBe(true);
    expect(error.status).toBe(401);
  });

  it("does not flag a 403 as an auth error — the token is fine, the caller is not an admin", async () => {
    server.use(
      http.get(`${BASE}/v1/me`, () =>
        HttpResponse.json(
          { code: "not_authorized", message: "nope", request_id: "req-9" },
          { status: 403 },
        ),
      ),
    );
    const error = await expectApiError(client().getMe());
    expect(error.isAuthError).toBe(false);
  });

  it("degrades gracefully when the error body is not the documented envelope", async () => {
    server.use(
      http.get(`${BASE}/v1/me`, () => new HttpResponse("<html>gateway</html>", { status: 502 })),
    );
    const error = await expectApiError(client().getMe());
    expect(error.code).toBe("http_502");
    expect(error.requestId).toBeNull();
    expect(error.message).toMatch(/502/);
  });

  it("falls back to the x-request-id HEADER when a non-JSON body carries no request_id", async () => {
    // Every response from `_CorrelationIdApp` (src/api/app.py) sets this header,
    // including ones built by the bare-Exception handler. Without reading it, a
    // gateway HTML 502 or an empty 401 surfaces no correlation id at all and the
    // operator has nothing to join CloudWatch logs on.
    server.use(
      http.get(
        `${BASE}/v1/me`,
        () =>
          new HttpResponse("<html>gateway</html>", {
            status: 502,
            headers: { "x-request-id": "corr-abc-123" },
          }),
      ),
    );
    const error = await expectApiError(client().getMe());
    expect(error.requestId).toBe("corr-abc-123");
    expect(error.code).toBe("http_502");
    expect(error.status).toBe(502);
  });

  it("prefers the envelope's request_id over the header when both are present", async () => {
    server.use(
      http.get(`${BASE}/v1/me`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Internal server error", request_id: "body-id" },
          { status: 500, headers: { "x-request-id": "header-id" } },
        ),
      ),
    );
    const error = await expectApiError(client().getMe());
    expect(error.requestId).toBe("body-id");
    expect(error.code).toBe("internal_error");
  });
});

describe("ApiClient pagination and filters", () => {
  it("passes the shipped request filters through as query params and returns the page envelope", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/requests`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    const page = await client().listRequests({
      status: "pending",
      provider: "aws",
      requester: "a@example.org",
      account: "",
      // Bare YYYY-MM-DD day strings, NOT ISO instants (requests.py's
      // Query pattern is ^\d{4}-\d{2}-\d{2}$ and to_date is INCLUSIVE).
      from_date: "2026-08-01",
      to_date: "2026-08-07",
    });
    expect(url).toContain("status=pending");
    expect(url).toContain("provider=aws");
    expect(url).toContain("requester=a%40example.org");
    expect(url).toContain("from_date=2026-08-01");
    expect(url).toContain("to_date=2026-08-07");
    expect(url).not.toContain("account=");
    expect(page.next_token).toBeNull();
  });

  it("forwards next_token opaquely without inspecting or rewriting it", async () => {
    let seenToken: string | null = null;
    server.use(
      http.get(`${BASE}/v1/requests`, ({ request }) => {
        seenToken = new URL(request.url).searchParams.get("next_token");
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listRequests({}, "eyJvcGFxdWUiOiJ0b2tlbiJ9==");
    expect(seenToken).toBe("eyJvcGFxdWUiOiJ0b2tlbiJ9==");
  });

  it("normalizes a MISSING next_token to null so getNextPageParam terminates", async () => {
    server.use(http.get(`${BASE}/v1/grants`, () => HttpResponse.json({ items: [] })));
    const page = await client().listGrants({ active: true });
    expect(page.next_token).toBeNull();
  });

  it("returns an EMPTY page with its non-null next_token intact — an empty page is NOT the end", async () => {
    // THE highest-risk behavior in this project. Every router's
    // _LIST_DESCRIPTION says it outright: authorization/filters are applied
    // AFTER each DynamoDB page is read, so a page can legitimately be
    // `items: []` while later pages still hold the caller's rows. A user
    // owning 1 row in an 81-row table was observed getting 5 consecutive
    // empty pages, each with a non-null next_token. The client must hand the
    // token back verbatim and must never normalize an empty page to terminal.
    server.use(
      http.get(`${BASE}/v1/requests`, () =>
        HttpResponse.json({ items: [], next_token: "t-next" }),
      ),
    );
    const page = await client().listRequests({});
    expect(page.items).toEqual([]);
    expect(page.next_token).toBe("t-next");
  });

  it("throws rather than fabricating a terminal page when the body is not the envelope", async () => {
    // `{items: [], next_token: null}` is byte-for-byte "no results, iteration
    // complete". Manufacturing that from a malformed body — a proxy interposing,
    // a contract break — would silently hide every remaining row while looking
    // like a clean finish. The failure must be loud.
    server.use(http.get(`${BASE}/v1/requests`, () => HttpResponse.json({ unexpected: true })));
    const error = await expectApiError(client().listRequests({}));
    expect(error.code).toBe("invalid_response");
    // The message must name the endpoint so "malformed body" is
    // distinguishable from "no results" in an operator's logs.
    expect(error.message).toContain("/v1/requests");
  });

  it("throws when items is present but is not an array", async () => {
    server.use(
      http.get(`${BASE}/v1/grants`, () => HttpResponse.json({ items: "nope", next_token: null })),
    );
    const error = await expectApiError(client().listGrants({ active: true }));
    expect(error.code).toBe("invalid_response");
  });

  it("throws when a list body is JSON but not an object at all", async () => {
    server.use(http.get(`${BASE}/v1/accounts`, () => HttpResponse.json("a string")));
    const error = await expectApiError(client().listAccounts({}));
    expect(error.code).toBe("invalid_response");
  });

  it("surfaces a non-JSON 200 as an ApiError, never a raw SyntaxError", async () => {
    // The error UI keys on `instanceof ApiError`; a SyntaxError escaping here
    // would bypass every ErrorState and crash the page instead.
    server.use(
      http.get(
        `${BASE}/v1/me`,
        () =>
          new HttpResponse("<html>gateway</html>", {
            status: 200,
            headers: { "content-type": "application/json", "x-request-id": "corr-json" },
          }),
      ),
    );
    const error = await expectApiError(client().getMe());
    expect(error).toBeInstanceOf(ApiError);
    expect(error.code).toBe("invalid_response");
    expect(error.message).toContain("/v1/me");
    // The correlation id is still recoverable from the header.
    expect(error.requestId).toBe("corr-json");
  });

  it("keeps a non-null next_token on an empty grants page too", async () => {
    server.use(
      http.get(`${BASE}/v1/grants`, () => HttpResponse.json({ items: [], next_token: "g-next" })),
    );
    const page = await client().listGrants({ active: true });
    expect(page.items).toEqual([]);
    expect(page.next_token).toBe("g-next");
  });

  it("keeps a non-null next_token on an empty audit page too", async () => {
    server.use(
      http.get(`${BASE}/v1/audit`, () => HttpResponse.json({ items: [], next_token: "a-next" })),
    );
    const page = await client().listAudit({ from_date: "2026-08-01", to_date: "2026-08-07" });
    expect(page.items).toEqual([]);
    expect(page.next_token).toBe("a-next");
  });

  it("sends the shipped grants filters — active, provider, requester, account; there is NO q", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/grants`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listGrants({
      active: true,
      provider: "aws",
      requester: "alex.lee@example.org",
      account: "123456789012",
    });
    expect(url).toContain("active=true");
    expect(url).toContain("provider=aws");
    expect(url).toContain("requester=alex.lee%40example.org");
    expect(url).toContain("account=123456789012");
    expect(url).not.toContain("q=");
  });

  it("surfaces the 422 unsupported_filter the API returns for active=false", async () => {
    // grants.py refuses active=false outright: historical grants are a
    // /v1/requests status query. The client must transmit `false` so this
    // envelope is what the UI actually sees.
    let url = "";
    server.use(
      http.get(`${BASE}/v1/grants`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json(
          {
            code: "unsupported_filter",
            message:
              "active=false is not supported; use GET /v1/requests with a status filter",
            request_id: "req-422",
          },
          { status: 422 },
        );
      }),
    );
    const error = await expectApiError(client().listGrants({ active: false }));
    expect(url).toContain("active=false");
    expect(error.code).toBe("unsupported_filter");
    expect(error.status).toBe(422);
  });

  it("sends the required audit date range and its optional filters", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/audit`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listAudit({
      from_date: "2026-08-01",
      to_date: "2026-08-07",
      actor: "admin@example.org",
      action: "request.approved",
      actor_type: "user",
      provider: "",
    });
    expect(url).toContain("from_date=2026-08-01");
    expect(url).toContain("to_date=2026-08-07");
    expect(url).toContain("actor=admin%40example.org");
    expect(url).toContain("action=request.approved");
    expect(url).toContain("actor_type=user");
    expect(url).not.toContain("provider=");
  });

  it("returns request detail with its audit_timeline under the shipped name", async () => {
    server.use(
      http.get(`${BASE}/v1/requests/r-1`, () =>
        HttpResponse.json({
          request: { request_id: "r-1", status: "granted" },
          audit_timeline: [{ event_id: "e-1", action: "request.created" }],
        }),
      ),
    );
    const detail = await client().getRequest("r-1");
    expect(detail.request.request_id).toBe("r-1");
    expect(detail.audit_timeline).toHaveLength(1);
    expect(detail.audit_timeline[0].event_id).toBe("e-1");
  });

  it("percent-encodes a request id with path-significant characters", async () => {
    server.use(
      http.get(`${BASE}/v1/requests/:id`, ({ params }) =>
        HttpResponse.json({ request: { request_id: params.id }, audit_timeline: [] }),
      ),
    );
    const detail = await client().getRequest("r 1/2");
    expect(detail.request.request_id).toBe("r 1/2");
  });

  it("sends the accounts filters as provider and SEARCH (not q) and never a limit", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/accounts`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listAccounts({ provider: "aws", search: "prod" });
    expect(url).toContain("provider=aws");
    expect(url).toContain("search=prod");
    expect(url).not.toContain("limit=");
    expect(url).not.toContain("q=");
  });

  it("requires a provider for the role catalog", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/roles`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listRoles("tencent");
    expect(url).toBe("?provider=tencent");
  });

  // Bug fix: the picker used to call listRoles WITHOUT an account, which
  // `evaluate_ruleset` treats as matching only wildcard (accounts == ["*"])
  // rules — account-scoped allow rules become invisible and account-scoped
  // deny rules aren't enforced until submit. `account` is OPTIONAL: omitting
  // it must reproduce today's exact URL (`buildQuery` drops `undefined`).
  it("listRoles appends account when provided, and omits it when not", async () => {
    let url = "";
    server.use(
      http.get(`${BASE}/v1/roles`, ({ request }) => {
        url = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    await client().listRoles("aws", "444444444444");
    expect(url).toBe("?provider=aws&account=444444444444");

    await client().listRoles("aws");
    expect(url).toBe("?provider=aws");
  });
});

describe("ApiClient write surface is an exact allowlist (Phase 4)", () => {
  // Phase 3b's "no method name implies a write" rule is retired: Phase 4's
  // whole purpose is to add exactly four write methods. This test replaces
  // the old exclusion filter with an allowlist of precisely those four names,
  // so a fifth undeclared mutation still fails the build — the same
  // liveness concern the guard file's own header calls out (a check that can
  // pass by finding nothing proves nothing).
  //
  // PHASE 5 EXTENSION (Task 13): `createApiKey`/`revokeApiKey` widen this to
  // six. Extended in the same commit that added them, mirroring
  // `src/__tests__/readonly-guard.test.ts`'s own exact-set check, which this
  // test duplicates independently rather than replaces.
  //
  // PHASE 5 EXTENSION (Task 14): `updateAutoApprove` (PUT, via the new `put`
  // transport helper) widens this to seven.
  //
  // PHASE 6 EXTENSION (Task 16): policy CRUD (`createPolicy`/`updatePolicy`/
  // `deletePolicy`) and the SCIM token lifecycle (`createScimToken`/
  // `revokeScimToken`) widen this to twelve. Extended in the same commit that
  // added them, as this test and readonly-guard.test.ts both demand of any new
  // write path.
  //
  // PHASE 7 EXTENSION (the deny-by-default posture toggle's write method)
  // widened this to thirteen.
  //
  // TASK 11 EXTENSION (approval workflows): `createWorkflow`/
  // `updateWorkflow`/`deleteWorkflow` widen this to sixteen.
  // `reorderWorkflows` (PUT `/v1/workflows/order`) does NOT match the
  // write-verb regex — it is not named create/update/delete/... — so it is
  // deliberately absent from this list, same reasoning as the private
  // transport helpers below.
  //
  // TASK 9 EXTENSION (ordered access ruleset): `updateRuleset` (PUT
  // `/v1/rules`) widens this to seventeen. `getRuleset` does NOT match the
  // write-verb regex, so it is deliberately absent, same as `reorderWorkflows`.
  //
  // CONSOLE ROLES EXTENSION: `updateConsoleRoles` (PUT `/v1/console-roles`)
  // widens the allowlist by one; `getConsoleRoles` does NOT match the
  // write-verb regex, so it moves only the exact-set backstop in
  // readonly-guard.test.ts.
  //
  // TASK 10 REMOVAL (ordered access-rules console replaces the
  // per-permission access-control model): the per-permission CREATE/UPDATE/
  // DELETE (Phase 6) and the posture write (Phase 7) are all deleted —
  // their backend routes were deleted outright in Task 6, and
  // `getRuleset`/`updateRuleset` are their sole replacement. This narrows
  // the count from seventeen to THIRTEEN.
  it("exposes exactly the seventeen declared write methods, nothing else", () => {
    // The exact PUBLIC allowlist. `post`/`put`/`delete` also match the
    // write-verb prefix but are the private transport helpers (TS `private`
    // is erased at runtime, so they are real own properties) — excluded
    // deliberately, by name, not by loosening the pattern, because none of
    // them issues a write of its own name's choosing: every call site names
    // the real verb.
    const names = Object.getOwnPropertyNames(ApiClient.prototype);
    const writeNames = names
      .filter((n) => /^(create|update|delete|approve|deny|revoke)[A-Z]\w*$/.test(n))
      .sort();
    expect(writeNames).toEqual(
      [
        "approveRequest",
        "createApiKey",
        "createRequest",
        "denyRequest",
        "revokeApiKey",
        "revokeGrant",
        "updateAutoApprove",
        "updateIdentity",
        "createScimToken",
        "revokeScimToken",
        "createWorkflow",
        "updateWorkflow",
        "deleteWorkflow",
        "updateRuleset",
        // CONSOLE ROLES EXTENSION: `updateConsoleRoles` (PUT /v1/console-roles)
        // widens this by one. `getConsoleRoles` is a GET and does not match.
        "updateConsoleRoles",
        "createAccountSync",
        // AWS sandbox leases: both POSTs match the write-verb regex.
        // `getMySandbox` and `listSandboxLeases` are GETs and do not.
        "createSandboxLease",
        "createSandboxExtension",
        // GitHub JIT web requests: POST /v1/github/requests. The three GitHub
        // reads are GETs and do not match.
        "createGitHubRequest",
      ].sort(),
    );
  });

  // --- Task 16b: the two admin reads the policy editor needs -------------

  it("listScimGroups GETs /v1/scim/groups and unwraps the envelope", async () => {
    // NOT /scim/v2/Groups: that path is inside the SCIM token-only space
    // (`is_scim_path`) and 401s an admin JWT — which is the whole reason this
    // /v1 route exists. Asserting the path here is what stops a future "tidy
    // up" from repointing it at the unreachable one.
    let seenPath = "";
    server.use(
      http.get(`${BASE}/v1/scim/groups`, ({ request }) => {
        seenPath = new URL(request.url).pathname;
        return HttpResponse.json({
          items: [{ scim_id: "g-1", display_name: "sre", member_count: 3 }],
          next_token: null,
        });
      }),
    );
    const page = await client().listScimGroups();
    expect(seenPath).toBe("/v1/scim/groups");
    expect(page.items).toEqual([{ scim_id: "g-1", display_name: "sre", member_count: 3 }]);
    expect(page.next_token).toBeNull();
  });

  it("listAdminPermissions GETs the UNFILTERED catalog, not /v1/roles", async () => {
    // The load-bearing distinction: `/v1/roles` is eligibility-filtered (it
    // feeds a request picker), so a policy editor sourced from it makes a
    // permission un-policyable the moment the admin is ineligible for it.
    // A handler for /v1/roles is registered and asserted UNTOUCHED, so this
    // fails loudly if the method is ever repointed at the filtered route.
    let rolesCalled = false;
    let seenPath = "";
    server.use(
      http.get(`${BASE}/v1/roles`, () => {
        rolesCalled = true;
        return HttpResponse.json({ items: [], next_token: null });
      }),
      http.get(`${BASE}/v1/admin/permissions`, ({ request }) => {
        seenPath = new URL(request.url).pathname;
        return HttpResponse.json({
          items: [{ provider: "alicloud", name: "AliyunOSSFullAccess" }],
          next_token: null,
        });
      }),
    );
    const page = await client().listAdminPermissions();
    expect(seenPath).toBe("/v1/admin/permissions");
    expect(rolesCalled).toBe(false);
    expect(page.items).toEqual([{ provider: "alicloud", name: "AliyunOSSFullAccess" }]);
  });

  it("issues only GET requests for the read methods", async () => {
    const methods: string[] = [];
    server.use(
      http.get(`${BASE}/v1/me`, ({ request }) => {
        methods.push(request.method);
        return HttpResponse.json(IDENTITY);
      }),
      http.get(`${BASE}/v1/requests`, ({ request }) => {
        methods.push(request.method);
        return HttpResponse.json({ items: [], next_token: null });
      }),
      http.get(`${BASE}/v1/roles`, ({ request }) => {
        methods.push(request.method);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    const api = client();
    await api.getMe();
    await api.listRequests({});
    await api.listRoles("aws");
    expect(methods).toEqual(["GET", "GET", "GET"]);
  });
});

describe("ApiClient write methods", () => {
  it("createRequest POSTs /v1/requests with the body and Idempotency-Key header, returns 201", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    let seenHeader: string | null = null;
    server.use(
      http.post(`${BASE}/v1/requests`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        seenHeader = request.headers.get("Idempotency-Key");
        return HttpResponse.json({ request_id: "r-9", status: "pending" }, { status: 201 });
      }),
    );
    const result = await client().createRequest(
      { provider: "aws", account_id: "123456789012", role: "ReadOnly", justification: "debugging" },
      "key-abc",
    );
    expect(seenMethod).toBe("POST");
    expect(seenHeader).toBe("key-abc");
    expect(seenBody).toEqual({
      provider: "aws",
      account_id: "123456789012",
      role: "ReadOnly",
      justification: "debugging",
    });
    expect(result).toEqual({ request_id: "r-9", status: "pending" });
  });

  it("createRequest includes requester_email in the body only when supplied", async () => {
    let seenBody: unknown = null;
    server.use(
      http.post(`${BASE}/v1/requests`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json({ request_id: "r-9", status: "pending" }, { status: 201 });
      }),
    );
    await client().createRequest(
      {
        provider: "aws",
        account_id: "1",
        role: "r",
        justification: "j",
        requester_email: "other@example.org",
      },
      "key-1",
    );
    expect(seenBody).toEqual({
      provider: "aws",
      account_id: "1",
      role: "r",
      justification: "j",
      requester_email: "other@example.org",
    });
  });

  it("createRequest surfaces the 400 missing_idempotency_key error", async () => {
    server.use(
      http.post(`${BASE}/v1/requests`, () =>
        HttpResponse.json(
          {
            code: "missing_idempotency_key",
            message: "Idempotency-Key header is required",
            request_id: "req-400",
          },
          { status: 400 },
        ),
      ),
    );
    const error = await expectApiError(
      client().createRequest(
        { provider: "aws", account_id: "1", role: "r", justification: "j" },
        "",
      ),
    );
    expect(error.code).toBe("missing_idempotency_key");
    expect(error.status).toBe(400);
  });

  it("approveRequest POSTs /v1/requests/{id}/approve with an empty body", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    server.use(
      http.post(`${BASE}/v1/requests/r-7/approve`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json({ request_id: "r-7", status: "approved" });
      }),
    );
    const result = await client().approveRequest("r-7");
    expect(seenMethod).toBe("POST");
    expect(seenBody).toEqual({});
    expect(result).toEqual({ request_id: "r-7", status: "approved" });
  });

  it("denyRequest POSTs /v1/requests/{id}/deny with the reason", async () => {
    let seenBody: unknown = null;
    server.use(
      http.post(`${BASE}/v1/requests/r-7/deny`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json({ request_id: "r-7", status: "denied" });
      }),
    );
    const result = await client().denyRequest("r-7", "not justified");
    expect(seenBody).toEqual({ reason: "not justified" });
    expect(result).toEqual({ request_id: "r-7", status: "denied" });
  });

  it("revokeGrant POSTs /v1/grants/{request_id}/revoke, omitting an absent reason", async () => {
    let seenBody: unknown = null;
    let seenUrl = "";
    server.use(
      http.post(`${BASE}/v1/grants/r-7/revoke`, async ({ request }) => {
        seenUrl = new URL(request.url).pathname;
        seenBody = await request.json();
        return HttpResponse.json({ request_id: "r-7", status: "revoked" });
      }),
    );
    const result = await client().revokeGrant("r-7");
    expect(seenUrl).toBe("/v1/grants/r-7/revoke");
    expect(seenBody).toEqual({});
    expect(result).toEqual({ request_id: "r-7", status: "revoked" });
  });

  it("revokeGrant surfaces a 202 revoke_queued answer distinctly from a completed revoke", async () => {
    server.use(
      http.post(`${BASE}/v1/grants/r-8/revoke`, () =>
        HttpResponse.json({ request_id: "r-8", status: "revoke_queued" }, { status: 202 }),
      ),
      http.post(`${BASE}/v1/grants/r-9/revoke`, () =>
        HttpResponse.json({ request_id: "r-9", status: "revoked" }),
      ),
    );
    const queued = await client().revokeGrant("r-8");
    const done = await client().revokeGrant("r-9");
    expect(queued).toEqual({ request_id: "r-8", status: "revoke_queued" });
    expect(isRevokeQueued(queued)).toBe(true);
    expect(done).toEqual({ request_id: "r-9", status: "revoked" });
    expect(isRevokeQueued(done)).toBe(false);
  });

  it("revokeGrant includes a supplied reason", async () => {
    let seenBody: unknown = null;
    server.use(
      http.post(`${BASE}/v1/grants/r-7/revoke`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json({ request_id: "r-7", status: "revoked" });
      }),
    );
    await client().revokeGrant("r-7", "compromised key");
    expect(seenBody).toEqual({ reason: "compromised key" });
  });

  it("surfaces a 409 invalid_state from approve/deny/revoke unchanged", async () => {
    server.use(
      http.post(`${BASE}/v1/requests/r-7/approve`, () =>
        HttpResponse.json(
          { code: "invalid_state", message: "Request is not pending", request_id: "req-409" },
          { status: 409 },
        ),
      ),
    );
    const error = await expectApiError(client().approveRequest("r-7"));
    expect(error.code).toBe("invalid_state");
    expect(error.status).toBe(409);
  });
});

/**
 * Task 13 (Phase 5): the three API-key methods. `revokeApiKey` is the load
 * bearing case here — it is the ONLY write path routed through the new
 * `delete` transport helper rather than `post`, specifically because
 * `DELETE /v1/api-keys/{key_id}` answers `204 No Content` with no body.
 * `post`'s unconditional `response.json()` would throw `invalidResponse` on
 * exactly this response, so a passing test here is what proves the new
 * helper — not a reused one — handles it.
 */
describe("ApiClient API-key methods (Task 13)", () => {
  it("listApiKeys unwraps the {api_keys: [...]} envelope into a bare array", async () => {
    const record = {
      key_id: "key-1",
      owner_email: "ci@example.org",
      scopes: ["requests:create"],
      created_at: "2026-08-01T00:00:00+00:00",
      last_used: null,
      revoked: false,
    };
    server.use(
      http.get(`${BASE}/v1/api-keys`, () => HttpResponse.json({ api_keys: [record] })),
    );
    const keys = await client().listApiKeys();
    // NOT the {items, next_token} envelope every other list endpoint uses —
    // this is deliberately a bare array, per routers/api_keys.py's
    // ApiKeyListResponse.
    expect(keys).toEqual([record]);
  });

  it("createApiKey POSTs {owner_email, scopes} and returns the one-time api_key", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    server.use(
      http.post(`${BASE}/v1/api-keys`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json(
          {
            key_id: "key-9",
            owner_email: "owner@example.org",
            scopes: ["audit:read"],
            created_at: "2026-08-11T00:00:00+00:00",
            api_key: "cab_secretvalue",
          },
          { status: 201 },
        );
      }),
    );
    const result = await client().createApiKey({
      owner_email: "owner@example.org",
      scopes: ["audit:read"],
    });
    expect(seenMethod).toBe("POST");
    expect(seenBody).toEqual({ owner_email: "owner@example.org", scopes: ["audit:read"] });
    expect(result.api_key).toBe("cab_secretvalue");
    expect(result.key_id).toBe("key-9");
  });

  it("createApiKey surfaces a 400 invalid_scope as an ApiError", async () => {
    server.use(
      http.post(`${BASE}/v1/api-keys`, () =>
        HttpResponse.json(
          { code: "invalid_scope", message: "Unknown scope: bogus", request_id: "req-400" },
          { status: 400 },
        ),
      ),
    );
    const error = await expectApiError(
      client().createApiKey({ owner_email: "owner@example.org", scopes: ["bogus"] }),
    );
    expect(error.code).toBe("invalid_scope");
    expect(error.status).toBe(400);
  });

  it("revokeApiKey issues DELETE /v1/api-keys/{key_id} and resolves on a bodyless 204", async () => {
    let seenMethod = "";
    let seenPath = "";
    server.use(
      http.delete(`${BASE}/v1/api-keys/key-1`, ({ request }) => {
        seenMethod = request.method;
        seenPath = new URL(request.url).pathname;
        // A REAL 204: no body at all, mirroring the shipped route exactly —
        // calling .json() on this response would throw, which is precisely
        // what `post`'s helper does and why `delete` must not reuse it.
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const result = await client().revokeApiKey("key-1");
    expect(seenMethod).toBe("DELETE");
    expect(seenPath).toBe("/v1/api-keys/key-1");
    expect(result).toBeUndefined();
  });

  it("revokeApiKey rejects with a 404 not_found for an unknown or already-revoked key", async () => {
    server.use(
      http.delete(`${BASE}/v1/api-keys/key-gone`, () =>
        HttpResponse.json(
          { code: "not_found", message: "API key not found or already revoked", request_id: "req-404" },
          { status: 404 },
        ),
      ),
    );
    const error = await expectApiError(client().revokeApiKey("key-gone"));
    expect(error.code).toBe("not_found");
    expect(error.status).toBe(404);
  });
});

/**
 * Task 14 (Phase 5): the auto-approve config methods. `updateAutoApprove` is
 * the load-bearing case here — it is the ONLY write path routed through the
 * new `put` transport helper rather than `post` or `delete`. Unlike
 * `revokeApiKey`'s 204-no-body response, `PUT /v1/config/auto-approve` DOES
 * return a body (`{auto_approve: bool}`, routers/config.py's
 * `AutoApproveResponse`), so a passing test here proves the request used the
 * PUT method specifically, not merely that a body came back.
 */
describe("ApiClient auto-approve config methods (Task 14)", () => {
  it("getAutoApprove issues GET and returns {auto_approve}", async () => {
    let seenMethod = "";
    server.use(
      http.get(`${BASE}/v1/config/auto-approve`, ({ request }) => {
        seenMethod = request.method;
        return HttpResponse.json({ auto_approve: true });
      }),
    );
    const result = await client().getAutoApprove();
    expect(seenMethod).toBe("GET");
    expect(result).toEqual({ auto_approve: true });
  });

  it("updateAutoApprove issues PUT with {enabled: true} and returns the echoed value", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    server.use(
      http.put(`${BASE}/v1/config/auto-approve`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json({ auto_approve: true });
      }),
    );
    const result = await client().updateAutoApprove(true);
    expect(seenMethod).toBe("PUT");
    expect(seenBody).toEqual({ enabled: true });
    expect(result).toEqual({ auto_approve: true });
  });

  it("updateAutoApprove issues PUT with {enabled: false}", async () => {
    let seenBody: unknown = null;
    server.use(
      http.put(`${BASE}/v1/config/auto-approve`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json({ auto_approve: false });
      }),
    );
    const result = await client().updateAutoApprove(false);
    expect(seenBody).toEqual({ enabled: false });
    expect(result).toEqual({ auto_approve: false });
  });

  it("updateAutoApprove surfaces a 403 not_authorized for a non-admin", async () => {
    server.use(
      http.put(`${BASE}/v1/config/auto-approve`, () =>
        HttpResponse.json(
          { code: "not_authorized", message: "Administrator privileges are required", request_id: "req-403" },
          { status: 403 },
        ),
      ),
    );
    const error = await expectApiError(client().updateAutoApprove(true));
    expect(error.code).toBe("not_authorized");
    expect(error.status).toBe(403);
  });
});

// TASK 10 REMOVAL: a describe block covering the deny-by-default posture
// toggle's GET/PUT client methods (Phase 7) lived here. Task 6 deleted that
// backend route outright (the ordered ruleset replaced it); the ruleset's
// `default_action` (see the ruleset methods below) is its sole replacement.

describe("ApiClient ruleset methods (Task 9)", () => {
  const RULESET_BODY = {
    version: 3,
    default_action: "deny",
    rules: [],
    updated_at: "2026-08-21T00:00:00Z",
    updated_by: "admin@example.org",
  };

  it("getRuleset issues GET /v1/rules and returns the envelope untouched", async () => {
    let seenMethod = "";
    server.use(
      http.get(`${BASE}/v1/rules`, ({ request }) => {
        seenMethod = request.method;
        return HttpResponse.json(RULESET_BODY);
      }),
    );
    const result = await client().getRuleset();
    expect(seenMethod).toBe("GET");
    expect(result).toEqual(RULESET_BODY);
  });

  it("updateRuleset issues PUT /v1/rules with the body and returns the echoed ruleset", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    const writeBody = { version: 2, default_action: "deny" as const, rules: [] };
    server.use(
      http.put(`${BASE}/v1/rules`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json(RULESET_BODY);
      }),
    );
    const result = await client().updateRuleset(writeBody);
    expect(seenMethod).toBe("PUT");
    expect(seenBody).toEqual(writeBody);
    expect(result).toEqual(RULESET_BODY);
  });

  it("updateRuleset surfaces a 409 conflict when the version is stale", async () => {
    server.use(
      http.put(`${BASE}/v1/rules`, () =>
        HttpResponse.json(
          {
            code: "conflict",
            message: "The ruleset changed since you loaded it; reload and re-apply your edits",
            request_id: "req-409",
          },
          { status: 409 },
        ),
      ),
    );
    const error = await expectApiError(
      client().updateRuleset({ version: 1, default_action: "deny", rules: [] }),
    );
    expect(error.code).toBe("conflict");
    expect(error.status).toBe(409);
  });
});

describe("postForm", () => {
  it("sends a urlencoded body with no Authorization header", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ access_token: "mat_a_b" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    const client = new ApiClient({
      baseUrl: "https://api.test",
      getAccessToken: () => "mat_stale_token",
      fetchImpl,
    });

    await client.postForm("/oauth/token", { grant_type: "refresh_token", client_id: "spa-console" });

    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe("https://api.test/oauth/token");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("content-type")).toBe("application/x-www-form-urlencoded");
    // A stale bearer on the login path is at best noise; asserting its absence
    // is what makes "the login transport never authenticates" structural.
    expect(new Headers(init.headers).get("authorization")).toBeNull();
    expect(init.credentials).toBe("omit");
    expect(init.body).toBe("grant_type=refresh_token&client_id=spa-console");
  });

  it("throws ApiError on a non-2xx", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }),
    );
    const client = new ApiClient({ baseUrl: "https://api.test", getAccessToken: () => null, fetchImpl });

    await expect(client.postForm("/oauth/token", {})).rejects.toBeInstanceOf(ApiError);
  });
});

// ---------------------------------------------------------------------------
// Request deadline and caller cancellation (F6).
//
// Every verb goes through one transport helper. Each verb is driven two ways:
// through its public method (the 30 s default) and through its private helper
// with explicit options. The fetch double honours its signal the way the
// platform does: it rejects with AbortError on abort, and a stalled body errors
// on abort too. A double that ignored the signal would prove nothing.
// ---------------------------------------------------------------------------

type Scenario = "never" | "stall-body" | "complete";

const DEFAULT_TIMEOUT_MS = 30_000;
const IDENTITY_BODY = { email: "a@example.org", actor_type: "user", is_admin: false };

function abortError(): DOMException {
  return new DOMException("The operation was aborted.", "AbortError");
}

// A missing signal (the code under test has not passed one yet) must mean "never
// aborts", not a TypeError, so a RED run fails on the real assertion.
function onSignal(signal: AbortSignal | undefined, fn: () => void): void {
  if (!signal) return;
  if (signal.aborted) fn();
  else signal.addEventListener("abort", fn, { once: true });
}

function fetchDouble(scenario: Scenario, status: number, json: unknown) {
  return vi.fn(
    (_url: string, init: RequestInit) =>
      new Promise<Response>((resolve, reject) => {
        const signal = init.signal ?? undefined;
        if (scenario === "never") {
          onSignal(signal, () => reject(abortError()));
          return;
        }
        const headers = { "content-type": "application/json", "x-request-id": "req-77" };
        if (scenario === "complete") {
          resolve(new Response(json === undefined ? null : JSON.stringify(json), { status, headers }));
          return;
        }
        // Headers arrive now; the body never finishes and errors on abort.
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            onSignal(signal, () => controller.error(abortError()));
          },
        });
        resolve(new Response(body, { status, headers }));
      }),
  );
}

function clientWith(fetchImpl: ReturnType<typeof fetchDouble>): ApiClient {
  return new ApiClient({
    baseUrl: BASE,
    getAccessToken: () => "tok-1",
    fetchImpl: fetchImpl as unknown as typeof fetch,
  });
}

/** Records a promise's outcome synchronously so a test can assert it is still pending. */
function track<T>(promise: Promise<T>) {
  let outcome: { ok: true; value: T } | { ok: false; error: unknown } | null = null;
  promise.then(
    (value) => {
      outcome = { ok: true, value };
    },
    (error: unknown) => {
      outcome = { ok: false, error };
    },
  );
  return {
    pending: () => outcome === null,
    succeeded: () => outcome?.ok === true,
    error: (): unknown => {
      if (outcome === null || outcome.ok) throw new Error("expected a rejection");
      return outcome.error;
    },
  };
}

type Internals = {
  get(path: string, options?: RequestOptions): Promise<unknown>;
  post(
    path: string,
    body: unknown,
    extraHeaders?: Record<string, string>,
    options?: RequestOptions,
  ): Promise<unknown>;
  put(path: string, body: unknown, options?: RequestOptions): Promise<unknown>;
  delete(path: string, options?: RequestOptions): Promise<unknown>;
};
const internals = (c: ApiClient) => c as unknown as Internals;

interface Verb {
  name: string;
  method: string;
  publicCall: (c: ApiClient) => Promise<unknown>;
  withOptions: (c: ApiClient, options: RequestOptions) => Promise<unknown>;
  /** DELETE's success body is empty, so its stall uses an error body that must be read. */
  stallStatus: number;
  completeStatus: number;
  completeJson: unknown;
}

const VERBS: Verb[] = [
  {
    name: "GET",
    method: "GET",
    publicCall: (c) => c.getMe(),
    withOptions: (c, o) => internals(c).get("/v1/me", o),
    stallStatus: 200,
    completeStatus: 200,
    completeJson: IDENTITY_BODY,
  },
  {
    name: "POST",
    method: "POST",
    publicCall: (c) => c.approveRequest("r-1"),
    withOptions: (c, o) => internals(c).post("/v1/requests/r-1/approve", {}, undefined, o),
    stallStatus: 200,
    completeStatus: 200,
    completeJson: { request_id: "r-1", status: "approved" },
  },
  {
    name: "PUT",
    method: "PUT",
    publicCall: (c) => c.updateAutoApprove(true),
    withOptions: (c, o) => internals(c).put("/v1/config/auto-approve", { enabled: true }, o),
    stallStatus: 200,
    completeStatus: 200,
    completeJson: { auto_approve: true },
  },
  {
    name: "DELETE",
    method: "DELETE",
    publicCall: (c) => c.revokeApiKey("k-1"),
    withOptions: (c, o) => internals(c).delete("/v1/api-keys/k-1", o),
    stallStatus: 500,
    completeStatus: 204,
    completeJson: undefined,
  },
  {
    name: "postForm",
    method: "POST",
    publicCall: (c) => c.postForm("/oauth/token", { grant_type: "refresh_token" }),
    withOptions: (c, o) => c.postForm("/oauth/token", { grant_type: "refresh_token" }, o),
    stallStatus: 200,
    completeStatus: 200,
    completeJson: { access_token: "a", refresh_token: "r", token_type: "Bearer", expires_in: 60 },
  },
];

describe.each(VERBS)("$name transport deadline", (verb) => {
  beforeEach(() => {
    // Only the timers this code schedules are faked, so undici's internals are untouched.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("sends the bearer token, omits credentials, and hands fetch a live signal", async () => {
    const fetchImpl = fetchDouble("complete", verb.completeStatus, verb.completeJson);
    await verb.publicCall(clientWith(fetchImpl));
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.method).toBe(verb.method);
    // postForm is the OAuth leg: it authenticates by body credential, never by bearer token.
    const auth = new Headers(init.headers).get("authorization");
    if (verb.name === "postForm") expect(auth).toBeNull();
    else expect(auth).toBe("Bearer tok-1");
    expect(init.credentials).toBe("omit");
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it("rejects with request_timeout when the fetch never settles, at the 30 s default", async () => {
    const fetchImpl = fetchDouble("never", verb.completeStatus, verb.completeJson);
    const outcome = track(verb.publicCall(clientWith(fetchImpl)));

    await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS - 1);
    expect(outcome.pending()).toBe(true);

    await vi.advanceTimersByTimeAsync(1);
    const error = outcome.error();
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("request_timeout");
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("honours an explicit timeoutMs instead of the default", async () => {
    const fetchImpl = fetchDouble("never", verb.completeStatus, verb.completeJson);
    const outcome = track(verb.withOptions(clientWith(fetchImpl), { timeoutMs: 5_000 }));

    await vi.advanceTimersByTimeAsync(4_999);
    expect(outcome.pending()).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    expect((outcome.error() as ApiError).code).toBe("request_timeout");
  });

  it("times out while the headers have arrived but the body stalls", async () => {
    const fetchImpl = fetchDouble("stall-body", verb.stallStatus, verb.completeJson);
    const outcome = track(verb.publicCall(clientWith(fetchImpl)));

    await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect((outcome.error() as ApiError).code).toBe("request_timeout");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("resolves a completed response, clears its timer, and removes its caller listener", async () => {
    const fetchImpl = fetchDouble("complete", verb.completeStatus, verb.completeJson);
    const caller = new AbortController();
    const removeSpy = vi.spyOn(caller.signal, "removeEventListener");

    const outcome = track(verb.withOptions(clientWith(fetchImpl), { signal: caller.signal }));
    await vi.advanceTimersByTimeAsync(0);

    expect(outcome.succeeded()).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    expect(removeSpy).toHaveBeenCalledWith("abort", expect.any(Function));
  });

  it("surfaces caller cancellation as AbortError, not request_timeout", async () => {
    const fetchImpl = fetchDouble("never", verb.completeStatus, verb.completeJson);
    const caller = new AbortController();
    const outcome = track(verb.withOptions(clientWith(fetchImpl), { signal: caller.signal }));

    caller.abort();
    await vi.advanceTimersByTimeAsync(0);

    const error = outcome.error();
    expect(error).not.toBeInstanceOf(ApiError);
    expect((error as Error).name).toBe("AbortError");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("surfaces caller cancellation during a stalled body as AbortError", async () => {
    const fetchImpl = fetchDouble("stall-body", verb.stallStatus, verb.completeJson);
    const caller = new AbortController();
    const outcome = track(verb.withOptions(clientWith(fetchImpl), { signal: caller.signal }));

    await vi.advanceTimersByTimeAsync(10_000);
    caller.abort();
    await vi.advanceTimersByTimeAsync(0);

    expect(outcome.error()).not.toBeInstanceOf(ApiError);
    expect((outcome.error() as Error).name).toBe("AbortError");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("rejects at once when the caller signal is already aborted", async () => {
    const fetchImpl = fetchDouble("never", verb.completeStatus, verb.completeJson);
    const caller = new AbortController();
    caller.abort();
    const outcome = track(verb.withOptions(clientWith(fetchImpl), { signal: caller.signal }));
    await vi.advanceTimersByTimeAsync(0);
    expect((outcome.error() as Error).name).toBe("AbortError");
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("ApiClient account sync methods (manual sync)", () => {
  const STATUS_BODY = {
    last_requested: null,
    cooldown_until: null,
    providers: [],
  };

  it("getAccountSyncStatus GETs /v1/admin/account-sync", async () => {
    let seenMethod = "";
    let seenPath = "";
    server.use(
      http.get(`${BASE}/v1/admin/account-sync`, ({ request }) => {
        seenMethod = request.method;
        seenPath = new URL(request.url).pathname;
        return HttpResponse.json(STATUS_BODY);
      }),
    );
    const result = await client().getAccountSyncStatus();
    expect(seenMethod).toBe("GET");
    expect(seenPath).toBe("/v1/admin/account-sync");
    expect(result).toEqual(STATUS_BODY);
  });

  it("createAccountSync POSTs /v1/admin/account-sync with {} and returns the queued body", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    const QUEUED = {
      status: "queued",
      requested_at: "2026-10-19T10:00:00+00:00",
      cooldown_until: "2026-10-19T10:05:00+00:00",
    };
    server.use(
      http.post(`${BASE}/v1/admin/account-sync`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json(QUEUED, { status: 202 });
      }),
    );
    const result = await client().createAccountSync();
    expect(seenMethod).toBe("POST");
    expect(seenBody).toEqual({});
    expect(result).toEqual(QUEUED);
  });
});

describe("ApiClient sandbox methods", () => {
  const LEASE = {
    lease_id: "l-1",
    status: "requested",
    end_reason: null,
    holder_email: "a@example.org",
    team: "Team-RnD",
    account_id: null,
    account_name: null,
    justification: "testing",
    jira_ref: null,
    created_at: "2026-10-27T10:00:00+00:00",
    started_at: null,
    expires_at: null,
    extension: null,
    provisioning_delayed: false,
    can_extend: false,
    last_spend_usd: null,
    last_spend_at: null,
    grants: null,
  };

  it("getMySandbox GETs /v1/sandbox/leases/mine", async () => {
    let seenMethod = "";
    let seenPath = "";
    const BODY = {
      lease: null,
      teams: ["Team-RnD"],
      terms: { lease_days: 7, extend_total_days: 14, notice_usd: 100, freeze_usd: 200 },
      accepting: true,
    };
    server.use(
      http.get(`${BASE}/v1/sandbox/leases/mine`, ({ request }) => {
        seenMethod = request.method;
        seenPath = new URL(request.url).pathname;
        return HttpResponse.json(BODY);
      }),
    );
    const result = await client().getMySandbox();
    expect(seenMethod).toBe("GET");
    expect(seenPath).toBe("/v1/sandbox/leases/mine");
    expect(result).toEqual(BODY);
  });

  it("createSandboxLease POSTs /v1/sandbox/leases with the body and Idempotency-Key, 202", async () => {
    let seenMethod = "";
    let seenBody: unknown = null;
    let seenKey: string | null = null;
    server.use(
      http.post(`${BASE}/v1/sandbox/leases`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        seenKey = request.headers.get("Idempotency-Key");
        return HttpResponse.json(LEASE, { status: 202 });
      }),
    );
    const result = await client().createSandboxLease(
      { justification: "testing", jira_ref: "RND-1234", team: "Team-RnD" },
      "key-sbx-1",
    );
    expect(seenMethod).toBe("POST");
    expect(seenKey).toBe("key-sbx-1");
    expect(seenBody).toEqual({ justification: "testing", jira_ref: "RND-1234", team: "Team-RnD" });
    expect(result).toEqual(LEASE);
  });

  it("createSandboxLease surfaces 400 missing_idempotency_key and 422 policy_violation", async () => {
    server.use(
      http.post(`${BASE}/v1/sandbox/leases`, ({ request }) =>
        request.headers.get("Idempotency-Key")
          ? HttpResponse.json(
              { code: "policy_violation", message: "New sandboxes are paused right now.", request_id: "r" },
              { status: 422 },
            )
          : HttpResponse.json(
              { code: "missing_idempotency_key", message: "Idempotency-Key header is required", request_id: "r" },
              { status: 400 },
            ),
      ),
    );
    const missing = await expectApiError(client().createSandboxLease({ justification: "x" }, ""));
    expect(missing.code).toBe("missing_idempotency_key");
    expect(missing.status).toBe(400);
    const paused = await expectApiError(client().createSandboxLease({ justification: "x" }, "k"));
    expect(paused.code).toBe("policy_violation");
    expect(paused.status).toBe(422);
  });

  it("createSandboxExtension POSTs /v1/sandbox/leases/{id}/extend with {} and Idempotency-Key", async () => {
    let seenMethod = "";
    let seenPath = "";
    let seenBody: unknown = null;
    let seenKey: string | null = null;
    server.use(
      http.post(`${BASE}/v1/sandbox/leases/:id/extend`, async ({ request }) => {
        seenMethod = request.method;
        seenPath = new URL(request.url).pathname;
        seenBody = await request.json();
        seenKey = request.headers.get("Idempotency-Key");
        return HttpResponse.json(LEASE, { status: 202 });
      }),
    );
    const result = await client().createSandboxExtension("l/1 x", "key-ext-1");
    expect(seenMethod).toBe("POST");
    // The id is percent-encoded into the path, never concatenated raw.
    expect(seenPath).toBe("/v1/sandbox/leases/l%2F1%20x/extend");
    expect(seenBody).toEqual({});
    expect(seenKey).toBe("key-ext-1");
    expect(result).toEqual(LEASE);
  });

  it("listSandboxLeases GETs /v1/admin/sandbox/leases and forwards next_token", async () => {
    const seen: string[] = [];
    const PAGE = { items: [LEASE], next_token: null, pool: { total: 10, leased: 3, idle: 7 } };
    server.use(
      http.get(`${BASE}/v1/admin/sandbox/leases`, ({ request }) => {
        const url = new URL(request.url);
        seen.push(`${url.pathname}${url.search}`);
        return HttpResponse.json(PAGE);
      }),
    );
    const first = await client().listSandboxLeases();
    const second = await client().listSandboxLeases("tok-2");
    expect(seen).toEqual(["/v1/admin/sandbox/leases", "/v1/admin/sandbox/leases?next_token=tok-2"]);
    expect(first).toEqual(PAGE);
    expect(second).toEqual(PAGE);
  });
});

describe("ApiClient console roles methods", () => {
  const DOC = { roles: [], version: 3, areas: [], full_admins: [] };

  it("getConsoleRoles GETs /v1/console-roles", async () => {
    let seenPath = "";
    server.use(
      http.get(`${BASE}/v1/console-roles`, ({ request }) => {
        seenPath = new URL(request.url).pathname;
        return HttpResponse.json(DOC);
      }),
    );
    const result = await client().getConsoleRoles();
    expect(seenPath).toBe("/v1/console-roles");
    expect(result).toEqual(DOC);
  });

  it("updateConsoleRoles PUTs roles and version", async () => {
    let seenBody: unknown;
    let seenMethod = "";
    server.use(
      http.put(`${BASE}/v1/console-roles`, async ({ request }) => {
        seenMethod = request.method;
        seenBody = await request.json();
        return HttpResponse.json(DOC);
      }),
    );
    const roles = [
      {
        id: "r1",
        name: "Key admins",
        description: "",
        permissions: { api_keys: "edit" as const },
        members: ["a@example.com"],
      },
    ];
    await client().updateConsoleRoles({ roles, version: 3 });
    expect(seenMethod).toBe("PUT");
    expect(seenBody).toEqual({ roles, version: 3 });
  });

  it("updateConsoleRoles sends only roles and version even if handed a full document", async () => {
    let seenBody: unknown;
    server.use(
      http.put(`${BASE}/v1/console-roles`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json(DOC);
      }),
    );
    await client().updateConsoleRoles({ ...DOC } as never);
    expect(seenBody).toEqual({ roles: [], version: 3 });
  });
});

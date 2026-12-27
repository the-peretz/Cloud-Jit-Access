// web/src/mocks/handlers.test.ts
//
// The MSW fixtures are what Tasks 5-12 and 15 render against, so a fixture that
// drifts from the shipped contract makes eight downstream tasks build against a
// fiction. These tests drive the handlers through the REAL ApiClient so the
// fixtures are exercised exactly as the app will exercise them.
import { http, HttpResponse } from "msw";
import { ApiClient } from "../api/client";
import { ApiError } from "../api/ApiError";
import { API_BASE, setMockIdentity } from "./handlers";
import { server } from "./server";
import { ME_ADMIN, ME_USER, REQUESTS } from "./data";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => "tok" });

/** Await a call that MUST reject with an ApiError, returning it narrowed. */
async function expectApiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    return error as ApiError;
  }
  throw new Error("Expected the request to reject with an ApiError, but it resolved");
}

it("serves an identity with the three identity fields and the sandbox block", async () => {
  const me = await api.getMe();
  expect(Object.keys(me).sort()).toEqual(["actor_type", "email", "is_admin", "sandbox"]);
  expect(me.sandbox).toEqual({ visible: false, accepting: false });
});

it("serves requests using the shipped field names", async () => {
  const page = await api.listRequests({});
  const record = page.items[0];
  expect(record.requester).toBeTypeOf("string");
  expect(record).not.toHaveProperty("requester_email");
  expect(record).not.toHaveProperty("decided_at");
  expect(record).not.toHaveProperty("approver_email");
  expect(record).not.toHaveProperty("principal");
});

it("paginates requests and terminates only on a null next_token", async () => {
  const seen: string[] = [];
  let token: string | null = null;
  let pages = 0;
  do {
    const page = await api.listRequests({}, token);
    seen.push(...page.items.map((r) => r.request_id));
    token = page.next_token;
    pages += 1;
    expect(pages).toBeLessThan(20);
  } while (token !== null);
  expect(seen).toHaveLength(REQUESTS.length);
});

it("filters requests by the inclusive to_date day string", async () => {
  const page = await api.listRequests({ from_date: "2026-08-06", to_date: "2026-08-06" });
  expect(page.items.map((r) => r.request_id)).toContain("r-1003");
});

it("tolerates a null account_name when filtering by account", async () => {
  // account_name is Optional[str] in schemas.py; a handler that calls
  // .includes() on it unguarded throws on the null row.
  const page = await api.listRequests({ account: "999" });
  expect(page.items).toEqual([]);
});

it("returns a request detail under audit_timeline", async () => {
  const detail = await api.getRequest("r-1002");
  expect(detail.request.request_id).toBe("r-1002");
  expect(detail.audit_timeline.length).toBeGreaterThan(0);
});

it("returns the shipped not_found envelope for an unknown request", async () => {
  const error = await expectApiError(api.getRequest("nope"));
  expect(error.code).toBe("not_found");
  expect(error.status).toBe(404);
});

it("serves grants as a projection of a request, with no grant-only identity fields", async () => {
  const page = await api.listGrants({ active: true });
  const grant = page.items[0];
  expect(grant.request_id).toBeTypeOf("string");
  expect(grant.requester).toBeTypeOf("string");
  expect(grant).not.toHaveProperty("grant_id");
  expect(grant).not.toHaveProperty("user_email");
  expect(grant).not.toHaveProperty("revoked_at");
  expect(grant).not.toHaveProperty("revoked_by");
});

it("refuses active=false with the shipped 422 unsupported_filter", async () => {
  const error = await expectApiError(api.listGrants({ active: false }));
  expect(error.code).toBe("unsupported_filter");
  expect(error.status).toBe(422);
});

it("refuses audit to a non-admin with 403 not_authorized", async () => {
  const error = await expectApiError(
    api.listAudit({ from_date: "2026-08-01", to_date: "2026-08-08" }),
  );
  expect(error.code).toBe("not_authorized");
  expect(error.status).toBe(403);
});

it("serves the audit log to an admin", async () => {
  setMockIdentity(ME_ADMIN);
  const page = await api.listAudit({ from_date: "2026-08-01", to_date: "2026-08-08" });
  expect(page.items.length).toBeGreaterThan(0);
  expect(page.next_token).toBeNull();
});

it("serves accounts and roles unpaginated with a null next_token", async () => {
  const accounts = await api.listAccounts({});
  expect(accounts.next_token).toBeNull();
  expect(accounts.items[0].label).toBeTypeOf("string");

  const roles = await api.listRoles("aws");
  expect(roles.next_token).toBeNull();
  expect(roles.items[0].time_limited).toBeTypeOf("boolean");
});

it("filters accounts by search, not q", async () => {
  const page = await api.listAccounts({ search: "demo-prod" });
  expect(page.items.map((a) => a.account_name)).toEqual(["demo-prod"]);
});

it("lets a test override serve an empty page carrying a non-null token", async () => {
  // The shape Tasks 7/10/11 assert their "Load more is still shown" tests
  // against. Proving it composes over the default handlers here means those
  // tasks can rely on the override working.
  server.use(
    http.get(`${API_BASE}/v1/requests`, () =>
      HttpResponse.json({ items: [], next_token: "more" }),
    ),
  );
  const page = await api.listRequests({});
  expect(page.items).toEqual([]);
  expect(page.next_token).toBe("more");
});

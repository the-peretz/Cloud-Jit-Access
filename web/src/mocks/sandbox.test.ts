import { ApiClient } from "../api/client";
import { ApiError } from "../api/ApiError";
import type { Account } from "../api/types";
import { API_BASE, setMockIdentity } from "./handlers";
import { server } from "./server";
import { ME_USER } from "./data";
import { SANDBOX_LEASES, resetSandbox, setMockSandbox } from "./sandbox";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetSandbox();
});
afterAll(() => server.close());

const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => "tok" });

async function expectApiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    return error as ApiError;
  }
  throw new Error("Expected the request to reject with an ApiError, but it resolved");
}

describe("extend", () => {
  const ACTIVE_ID = SANDBOX_LEASES.active.lease_id;

  it("replays the SAME Idempotency-Key as 202 with the pending extension", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    const first = await api.createSandboxExtension(ACTIVE_ID, "key-a");
    const replay = await api.createSandboxExtension(ACTIVE_ID, "key-a");
    expect(first.extension?.status).toBe("pending");
    expect(replay).toEqual(first);
    expect(replay.can_extend).toBe(false);
  });

  it("refuses a DIFFERENT key after an extension with 409 invalid_state", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    await api.createSandboxExtension(ACTIVE_ID, "key-a");
    const refused = await expectApiError(api.createSandboxExtension(ACTIVE_ID, "key-b"));
    expect(refused.status).toBe(409);
    expect(refused.code).toBe("invalid_state");
  });

  it("is 422 policy_violation while the lane is paused", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active, accepting: false });
    const paused = await expectApiError(api.createSandboxExtension(ACTIVE_ID, "key-a"));
    expect(paused.status).toBe(422);
    expect(paused.code).toBe("policy_violation");
    expect(paused.message).toBe("New sandboxes are paused right now.");
  });

  it("still replays an accepted extension while paused (a replay answers before the gate)", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    await api.createSandboxExtension(ACTIVE_ID, "key-a");
    setMockSandbox({ accepting: false });
    const replay = await api.createSandboxExtension(ACTIVE_ID, "key-a");
    expect(replay.extension?.status).toBe("pending");
  });

  it("is 409 for a lease that is not active, and 404 for someone else's", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.frozen });
    const frozen = await expectApiError(
      api.createSandboxExtension(SANDBOX_LEASES.frozen.lease_id, "k"),
    );
    expect(frozen.status).toBe(409);
    const foreign = await expectApiError(api.createSandboxExtension("lease-other", "k"));
    expect(foreign.status).toBe(404);
  });
});

describe("can_extend follows the backend rule, not a fixed fixture value", () => {
  it("is true on /mine for an active, unextended lease while accepting", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    expect((await api.getMySandbox()).lease?.can_extend).toBe(true);
  });

  it("is false on /mine while the lane is paused", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active, accepting: false });
    expect((await api.getMySandbox()).lease?.can_extend).toBe(false);
  });

  it("is false on /mine once an extension exists", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    await api.createSandboxExtension(SANDBOX_LEASES.active.lease_id, "key-a");
    expect((await api.getMySandbox()).lease?.can_extend).toBe(false);
  });

  it("is always false on the admin list, even for an admin who is the holder", async () => {
    // The backend's admin list never passes a viewer to `present_lease`, so
    // `can_extend` is false for every item. `lease-active` is on the SECOND
    // page (next_token "4"); the first page holds no active lease and would
    // pass vacuously.
    setMockIdentity({ ...ME_USER, is_admin: true });
    const first = await api.listSandboxLeases();
    const second = await api.listSandboxLeases(first.next_token ?? undefined);
    const active = second.items.find((item) => item.lease_id === SANDBOX_LEASES.active.lease_id);
    expect(active, "the page read must contain the active lease").toBeDefined();
    expect(active?.holder_email).toBe(ME_USER.email);
    expect(active?.can_extend).toBe(false);
    expect([...first.items, ...second.items].every((item) => item.can_extend === false)).toBe(true);
  });
});

describe("account list sandbox label", () => {
  it("is an explicit null on ordinary accounts and an object on a leased one", async () => {
    const { items } = await api.listAccounts({});
    const byId = new Map(items.map((a) => [a.account_id, a]));
    expect(byId.get("123456789012")?.sandbox).toBeNull();
    expect(byId.get("111122223333")?.sandbox).toEqual({
      holder_email: "alex.lee@example.org",
      expires_at: "2026-10-27T09:03:00+00:00",
    });
  });

  it("a consumer written for the wire shape handles null without throwing", async () => {
    // The `!= null` form is what the Account type's docblock requires; the old
    // `!== undefined` form would throw on `.expires_at` for every null account.
    const labelOf = (account: Account) =>
      account.sandbox != null ? `${account.label} · ends ${account.sandbox.expires_at}` : account.label;
    const { items } = await api.listAccounts({});
    expect(() => items.map(labelOf)).not.toThrow();
    expect(labelOf(items[0])).toBe(items[0].label);
  });
});

describe("grants on /mine follow present_lease", () => {
  const NON_ACTIVE = ["requested", "provisioning", "activating", "frozen", "ended", "failed"] as const;

  it.each(NON_ACTIVE)("is an empty array, never null, for a %s lease", async (status) => {
    setMockSandbox({ lease: SANDBOX_LEASES[status] });
    expect((await api.getMySandbox()).lease?.grants).toEqual([]);
  });

  it("is an empty array for a lease the caller just created (the create answer itself is null)", async () => {
    const created = await api.createSandboxLease({ justification: "x" }, "key-new");
    expect(created.grants).toBeNull();
    expect((await api.getMySandbox()).lease?.grants).toEqual([]);
  });

  it("keeps null for an ACTIVE lease whose grants could not be read", async () => {
    setMockSandbox({ lease: { ...SANDBOX_LEASES.active, grants: null } });
    expect((await api.getMySandbox()).lease?.grants).toBeNull();
  });

  it("passes the grants of an active lease through", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    expect((await api.getMySandbox()).lease?.grants).toEqual(SANDBOX_LEASES.active.grants);
  });
});

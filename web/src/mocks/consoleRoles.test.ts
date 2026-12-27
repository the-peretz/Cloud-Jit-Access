// The console-roles mock must refuse what the real backend refuses
// (src/security/console_roles.py), or a Task 15 test passes against a lie.
import { ApiClient } from "../api/client";
import { ApiError } from "../api/ApiError";
import { createQueryClient } from "../api/ApiProvider";
import { useConsoleRoles } from "../api/consoleRoles";
import { API_BASE, setConsoleRolesEnabled, setMockIdentity } from "./handlers";
import { server } from "./server";
import { CONSOLE_ROLES_DOC, ME_ADMIN, ME_USER } from "./data";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => "tok" });

async function apiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    return error as ApiError;
  }
  throw new Error("expected rejection");
}

describe("console roles mock", () => {
  it("answers a non-admin 403 even when the feature is off", async () => {
    setConsoleRolesEnabled(false);
    const error = await apiError(api.getConsoleRoles());
    expect([error.status, error.code]).toEqual([403, "not_authorized"]);
  });

  it("answers an admin 404 feature_disabled when the flag is off", async () => {
    setMockIdentity(ME_ADMIN);
    setConsoleRolesEnabled(false);
    const error = await apiError(api.getConsoleRoles());
    expect([error.status, error.code]).toEqual([404, "feature_disabled"]);
  });

  it("rejects a body with an extra key (400), accepts exactly {roles, version} and bumps the version, 409 when stale", async () => {
    setMockIdentity(ME_ADMIN);
    const { roles, version } = CONSOLE_ROLES_DOC;
    const raw = (body: unknown) =>
      fetch(`${API_BASE}/v1/console-roles`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

    const extra = await raw({ ...CONSOLE_ROLES_DOC });
    expect(extra.status).toBe(400);
    expect((await extra.json()).code).toBe("invalid_request");
    expect((await raw({ roles, version: true })).status).toBe(400);
    expect((await raw({ roles, version: -1 })).status).toBe(400);
    expect((await raw({ roles: "x", version })).status).toBe(400);

    const saved = await api.updateConsoleRoles({ roles, version });
    expect(saved.version).toBe(version + 1);

    const stale = await apiError(api.updateConsoleRoles({ roles, version }));
    expect([stale.status, stale.code]).toEqual([409, "conflict"]);
  });
});

describe("useConsoleRoles retry policy", () => {
  it("sets no per-query retry, so the global policy applies", () => {
    expect(useConsoleRoles.toString()).not.toMatch(/\bretry\b/);
  });

  it("the global policy does not retry 401/403/404", () => {
    const retry = createQueryClient().getDefaultOptions().queries?.retry as (
      count: number,
      error: Error,
    ) => boolean;
    for (const status of [401, 403, 404]) {
      const error = new ApiError({ status, code: "x", message: "m" } as never);
      expect(retry(0, error)).toBe(false);
    }
    expect(retry(0, new Error("boom"))).toBe(true);
  });
});

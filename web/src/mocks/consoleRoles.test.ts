// The console-roles mock must refuse what the real backend refuses
// (src/security/console_roles.py), or a Task 15 test passes against a lie.
import { ApiClient } from "../api/client";
import { ApiError } from "../api/ApiError";
import { createQueryClient } from "../api/ApiProvider";
import { useConsoleRoles } from "../api/consoleRoles";
import { API_BASE, setConsoleRolesEnabled, setMockIdentity } from "./handlers";
import { server } from "./server";
import { CONSOLE_ROLES_DOC, ME_ADMIN, ME_USER, meWithPermissions } from "./data";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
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

describe("view areas in the mocks", () => {
  it("accepts edit on any area", async () => {
    setMockIdentity(ME_ADMIN);
    const { roles, version } = CONSOLE_ROLES_DOC;
    const edited = [{ ...roles[0]!, permissions: { audit: "edit" as const, requests: "edit" as const } }];
    const saved = await api.updateConsoleRoles({ roles: edited, version });
    expect(saved.roles[0]!.permissions).toEqual({ audit: "edit", requests: "edit" });
  });

  it("offers all three levels and marks the admin-equivalent areas", () => {
    for (const area of CONSOLE_ROLES_DOC.areas) {
      expect(area.levels).toEqual(["none", "read", "edit"]);
    }
    const equivalent = CONSOLE_ROLES_DOC.areas.filter((a) => a.admin_equivalent_level === "edit");
    expect(equivalent.map((a) => a.key)).toEqual(["rules", "scim_tokens", "workflows", "requests"]);
  });

  const AUDIT_PATH = "/v1/audit?from_date=2026-08-01&to_date=2026-08-09";
  const LOOKUPS = [
    [AUDIT_PATH, ["audit"]],
    ["/v1/providers?scope=all", ["audit", "workflows", "requests"]],
    ["/v1/scim/groups", ["workflows"]],
    ["/v1/admin/permissions", ["workflows"]],
    ["/v1/workflows", ["workflows"]],
    ["/v1/admin/sandbox/leases", ["sandboxes"]],
  ] as const;

  it.each(LOOKUPS)("gates %s on the server's areas", async (path, allowed) => {
    for (const level of ["read", "edit"] as const) for (const area of ["audit", "workflows", "requests", "sandboxes"] as const) {
      setMockIdentity(meWithPermissions({ [area]: level }));
      const response = await fetch(`${API_BASE}${path}`);
      expect([area, response.status]).toEqual([
        area,
        (allowed as readonly string[]).includes(area) ? 200 : 403,
      ]);
    }
  });

  it("honors requester= only for an admin or a requests viewer", async () => {
    const all = (await api.listGrants({ active: true }, null)).items.length;
    setMockIdentity(meWithPermissions({ audit: "read" }));
    const ignored = await api.listGrants({ active: true, requester: "nobody" }, null);
    expect(ignored.items).toHaveLength(all);
    expect((await api.listRequests({ requester: "nobody" }, null)).items).not.toEqual([]);

    setMockIdentity(meWithPermissions({ requests: "read" }));
    expect((await api.listGrants({ active: true, requester: "nobody" }, null)).items).toEqual([]);
    expect((await api.listRequests({ requester: "nobody" }, null)).items).toEqual([]);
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

describe("request actions in the mocks", () => {
  const approve = (id: string) => api.approveRequest(id);
  const deny = (id: string) => api.denyRequest(id, "no");
  const revoke = (id: string) => api.revokeGrant(id);
  // r-1001 is ME_USER's own; r-1003 is someone else's.

  it.each([approve, deny, revoke])("refuses a requests reader and a workflows editor", async (act) => {
    for (const me of [meWithPermissions({ requests: "read" }), meWithPermissions({ workflows: "edit" })]) {
      setMockIdentity(me);
      const error = await apiError(act("r-1003"));
      expect([error.status, error.code]).toEqual([403, "not_authorized"]);
    }
  });

  it.each([approve, deny, revoke])("admits a requests editor on someone else's row", async (act) => {
    setMockIdentity(meWithPermissions({ requests: "edit" }));
    await expect(act("r-1003")).resolves.toMatchObject({ request_id: "r-1003" });
  });

  it("refuses an editor's own approval, but lets them deny and revoke it", async () => {
    const me = meWithPermissions({ requests: "edit" });
    setMockIdentity({ ...me, email: ` ${me.email.toUpperCase()} ` });
    const error = await apiError(approve("r-1001"));
    expect([error.status, error.code, error.message]).toEqual([
      403,
      "self_approval",
      "You cannot approve your own request.",
    ]);
    await expect(deny("r-1001")).resolves.toMatchObject({ status: "denied" });
    await expect(revoke("r-1001")).resolves.toMatchObject({ status: "revoked" });
  });

  it("lets a full admin approve anything", async () => {
    setMockIdentity({ ...ME_ADMIN, email: ME_USER.email });
    await expect(approve("r-1001")).resolves.toMatchObject({ status: "approved" });
  });
});

describe("workflow writes in the mocks", () => {
  const body = {
    name: "n",
    enabled: true,
    priority: 10,
    conditions: { permissions_in: ["ReadOnlyAccess"] },
    action: { auto_approve: true as const },
  };
  const writes = [
    () => api.createWorkflow(body),
    () => api.updateWorkflow("wf-mock-1", body),
    () => api.reorderWorkflows(["wf-mock-1"]),
    () => api.deleteWorkflow("wf-mock-1"),
  ];

  it("refuses them to a workflows reader and a requests editor", async () => {
    for (const me of [meWithPermissions({ workflows: "read" }), meWithPermissions({ requests: "edit" })]) {
      setMockIdentity(me);
      for (const write of writes) {
        expect((await apiError(write())).status).toBe(403);
      }
    }
  });

  it("admits a workflows editor", async () => {
    setMockIdentity(meWithPermissions({ workflows: "edit" }));
    for (const write of writes) await write();
  });
});

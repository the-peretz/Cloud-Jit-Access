// web/e2e/sandbox.spec.ts
//
// The sandbox lease lane, end to end against the real built bundle: request a
// sandbox, wait while it is prepared, get access to it, extend it, and see the
// extension confirmed. Auth and the v1 API are mocked at the network layer
// (fixtures.ts), so the BACKEND AS BUILT is what the stub below has to imitate:
// `src/api/routers/sandbox.py` and `src/core/sandbox/leases.py`.
//
//  - `GET /v1/sandbox/leases/mine` answers `{lease, teams, terms, accepting,
//    default_role}`.
//  - create and extend answer 202 and require an Idempotency-Key (400
//    `missing_idempotency_key` otherwise); the extend route reads no body.
//  - `grants` is `[]` on a lease that is not active (the backend sets it); it is
//    only loaded, and only ever null when unreadable, on an active one.
//  - `/v1/roles?account=` is eligibility-filtered, so the stub must return
//    DevAdminAccess for the Request access dialog to preselect it.
//
// What a unit test cannot prove, and this does: the keys really cross the wire,
// the page really leaves "Getting ready" through its own polling (10 s), and the
// extension is shown as confirmed only after a later read says so.
import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

const API = "https://api.e2e.test";
const ME_EMAIL = "e2e@example.org";
const ACCOUNT_ID = "111122223333";
const ACCOUNT_NAME = "sandbox-pool-007";
const STARTED_AT = "2026-10-27T09:03:00+00:00";
// The backend defaults (`_TERMS` in src/core/sandbox/leases.py).
const TERMS = { lease_days: 15, extend_total_days: 30, notice_usd: 200, freeze_usd: 400 };

// The two dates the flow shows: start + lease_days, then start + extend_total_days.
const FIRST_END_AT = "2026-11-11T09:03:00+00:00";
const EXTENDED_END_AT = "2026-11-26T09:03:00+00:00";
const FIRST_END = /Nov 11, 2026/;
const EXTENDED_END = /Nov 26, 2026/;

type Stage = "none" | "provisioning" | "active" | "extension_pending" | "extension_confirmed";

interface SandboxStub {
  stage: Stage;
  createKey: string | undefined;
  createBody: Record<string, unknown> | undefined;
  extendKey: string | undefined;
  rolesAccounts: Array<string | null>;
}

function leaseFor(stage: Exclude<Stage, "none">) {
  const running = stage !== "provisioning";
  const extension =
    stage === "extension_pending"
      ? { status: "pending", target_expires_at: EXTENDED_END_AT }
      : stage === "extension_confirmed"
        ? { status: "confirmed", target_expires_at: EXTENDED_END_AT }
        : null;
  return {
    lease_id: "lease-e2e-1",
    status: running ? "active" : "provisioning",
    end_reason: null,
    holder_email: ME_EMAIL,
    team: "Team-RnD",
    account_id: running ? ACCOUNT_ID : null,
    account_name: running ? ACCOUNT_NAME : null,
    justification: "E2E sandbox purpose",
    jira_ref: null,
    created_at: "2026-10-27T09:00:00+00:00",
    started_at: running ? STARTED_AT : null,
    expires_at: stage === "extension_confirmed" ? EXTENDED_END_AT : running ? FIRST_END_AT : null,
    extension,
    provisioning_delayed: false,
    // The backend says false once an extension is pending or done.
    can_extend: stage === "active",
    last_spend_usd: running ? 12.5 : null,
    last_spend_at: running ? "2026-10-27T10:00:00+00:00" : null,
    // [] when not active; the real route loads it for an active lease.
    grants: [],
  };
}

async function installSandboxStub(page: Page): Promise<SandboxStub> {
  const stub: SandboxStub = {
    stage: "none",
    createKey: undefined,
    createBody: undefined,
    extendKey: undefined,
    rolesAccounts: [],
  };

  // Registered after the fixture's own `/v1/**` route, so it is consulted first;
  // anything it does not own falls through to that one.
  await page.route(`${API}/v1/**`, async (route, request) => {
    const url = new URL(request.url());
    const { pathname } = url;
    const method = request.method();
    const respond = (status: number, body: unknown) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    const missingKey = () =>
      respond(400, {
        code: "missing_idempotency_key",
        message: "Idempotency-Key header is required",
        request_id: "e2e-missing-key",
      });

    if (method === "GET" && pathname === "/v1/sandbox/leases/mine") {
      return respond(200, {
        lease: stub.stage === "none" ? null : leaseFor(stub.stage),
        teams: ["Team-RnD"],
        terms: TERMS,
        accepting: true,
        default_role: stub.stage === "none" || stub.stage === "provisioning" ? null : "DevAdminAccess",
      });
    }

    if (method === "POST" && pathname === "/v1/sandbox/leases") {
      const key = request.headers()["idempotency-key"];
      if (!key || !key.trim()) return missingKey();
      stub.createKey = key;
      stub.createBody = request.postDataJSON() as Record<string, unknown>;
      stub.stage = "provisioning";
      return respond(202, { ...leaseFor("provisioning"), status: "requested" });
    }

    const extend = /^\/v1\/sandbox\/leases\/([^/]+)\/extend$/.exec(pathname);
    if (method === "POST" && extend) {
      const key = request.headers()["idempotency-key"];
      if (!key || !key.trim()) return missingKey();
      stub.extendKey = key;
      stub.stage = "extension_pending";
      return respond(202, leaseFor("extension_pending"));
    }

    if (method === "GET" && pathname === "/v1/accounts") {
      const leased = stub.stage !== "none" && stub.stage !== "provisioning";
      return respond(200, {
        items: [
          {
            account_id: ACCOUNT_ID,
            account_name: ACCOUNT_NAME,
            provider: "aws",
            label: `${ACCOUNT_NAME} (${ACCOUNT_ID})`,
            sandbox: leased ? { holder_email: ME_EMAIL, expires_at: FIRST_END_AT } : null,
          },
        ],
        next_token: null,
      });
    }

    if (method === "GET" && pathname === "/v1/roles") {
      stub.rolesAccounts.push(url.searchParams.get("account"));
      return respond(200, {
        items: [{ name: "DevAdminAccess", provider: "aws", time_limited: true, duration_hours: 12 }],
        next_token: null,
      });
    }

    return route.fallback();
  });

  return stub;
}

test("Sandbox: request, get ready, request access, extend and see it confirmed", async ({
  signedIn: page,
}) => {
  // Two real 10 s polls (preparing, then extension pending) sit inside the flow.
  test.setTimeout(90_000);
  const slow = { timeout: 25_000 };
  const stub = await installSandboxStub(page);

  // --- Request a sandbox -----------------------------------------------------
  await page.goto("/");
  const nav = page.getByRole("navigation");
  await expect(nav.getByRole("link", { name: "My sandbox" })).toBeVisible();
  await nav.getByRole("link", { name: "Request a sandbox" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Request a sandbox" })).toBeVisible();

  // The numbers on the page come from `terms`, not from constants.
  await expect(page.getByText("15 days")).toBeVisible();

  await page.getByLabel("What will you use it for?").fill("E2E sandbox purpose");
  await page.getByRole("button", { name: "Request sandbox" }).click();

  // --- Lands on My sandbox, still being prepared ------------------------------
  await expect(page).toHaveURL(/\/sandbox$/);
  await expect(page.getByRole("heading", { level: 1, name: "My sandbox" })).toBeVisible();
  await expect(page.getByText("Getting ready", { exact: true })).toBeVisible();
  await expect(page.getByText(/Getting your sandbox ready/)).toBeVisible();

  // The real POST: a key on the wire, and the body the backend reads.
  expect(stub.createKey).toBeTruthy();
  expect(stub.createBody).toEqual({ justification: "E2E sandbox purpose" });

  // --- The lease turns active; the page notices on its own poll ---------------
  stub.stage = "active";
  await expect(page.getByText("Active", { exact: true })).toBeVisible(slow);
  await expect(page.getByRole("heading", { level: 2, name: ACCOUNT_NAME })).toBeVisible();
  await expect(page.getByText(FIRST_END)).toBeVisible();
  await expect(page.getByText("Nobody yet")).toBeVisible();

  // --- Request access: the dialog opens on the sandbox account ---------------
  await page.getByRole("button", { name: "Request access" }).click();
  const dialog = page.getByRole("dialog", { name: "New request" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("Account", { exact: true })).toHaveValue(ACCOUNT_ID);
  // DevAdminAccess is only selectable because /v1/roles returned it for THIS account.
  await expect(dialog.getByLabel("Role")).toHaveValue("DevAdminAccess");
  expect(stub.rolesAccounts).toContain(ACCOUNT_ID);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);

  // --- Extend: confirm, then "confirming", then the new end date -------------
  await page.getByRole("button", { name: "Extend to 30 days" }).click();
  const extendDialog = page.getByRole("dialog", { name: "Extend your sandbox" });
  await expect(extendDialog).toBeVisible();
  await expect(extendDialog.getByText(EXTENDED_END)).toBeVisible();
  await extendDialog.getByRole("button", { name: "Extend to 30 days" }).click();
  await expect(extendDialog).toHaveCount(0);

  expect(stub.extendKey).toBeTruthy();
  await expect(page.getByText("Extension requested — confirming with AWS…")).toBeVisible();
  // Still the old date until a read says the extension happened.
  await expect(page.getByText(FIRST_END)).toBeVisible();
  await expect(page.getByRole("button", { name: "Extend to 30 days" })).toHaveCount(0);

  stub.stage = "extension_confirmed";
  await expect(page.getByText(EXTENDED_END)).toBeVisible(slow);
  await expect(page.getByText("Extension requested — confirming with AWS…")).toHaveCount(0);
  await expect(page.getByText(FIRST_END)).toHaveCount(0);
});

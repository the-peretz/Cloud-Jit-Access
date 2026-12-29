// web/src/pages/Settings.test.tsx
//
// Task 13 — the admin Settings page: an API-key table plus a create dialog.
// `GET /v1/api-keys` is human-admin-only (routers/api_keys.py), so this
// mirrors AuditPage.test.tsx's admin-gate shape: render nothing for a
// resolved non-admin, never flash the refusal while identity is pending, and
// never fire a guaranteed-403 request.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";
import { renderApp } from "../test/render";
import { server } from "../mocks/server";
import {
  API_BASE,
  resetAccountSync,
  resetApiKeys,
  resetAutoApprove,
  resetRuleset,
  setMockIdentity,
} from "../mocks/handlers";
import { API_KEYS, ME_ADMIN, ME_USER, meWithPermissions } from "../mocks/data";
import type { SettingsArea } from "../api/types";
import { SettingsPage } from "./Settings";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetApiKeys();
  resetAutoApprove();
  // RulesSection (Task 10) now mounts under SettingsPage and issues GET
  // /v1/rules — reset its module state too, same reasoning as
  // resetAutoApprove above, in case a future test here saves a change.
  resetRuleset();
  resetAccountSync();
});
afterAll(() => server.close());

function asAdmin() {
  setMockIdentity(ME_ADMIN);
}

function captureUrls() {
  const urls: string[] = [];
  server.use(
    http.get(`${API_BASE}/v1/api-keys`, ({ request }) => {
      urls.push(new URL(request.url).pathname);
      return HttpResponse.json({ api_keys: [] });
    }),
  );
  return urls;
}

async function findTableBody() {
  const table = await screen.findByRole("table", { name: /api keys/i });
  return within(table.querySelector("tbody") as HTMLElement);
}

describe("SettingsPage", () => {
  describe("admin gate", () => {
    // Brief test: "non-admin sees no settings page".
    it("renders nothing for a resolved non-admin", async () => {
      const { container } = renderApp(<SettingsPage />, { route: "/settings" });
      await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
      expect(container).toBeEmptyDOMElement();
    });

    // Task 14: the auto-approve toggle mounts INSIDE SettingsPage, above the
    // key table — it must be unreachable by the exact same admin gate the
    // rest of the page uses, not merely absent by coincidence of where it
    // happens to render.
    it("does not render the auto-approve toggle for a resolved non-admin", async () => {
      renderApp(<SettingsPage />, { route: "/settings" });
      await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
      expect(screen.queryByRole("switch", { name: /auto-approve/i })).not.toBeInTheDocument();
    });

    it("issues no api-keys request for a non-admin", async () => {
      const urls = captureUrls();
      renderApp(<SettingsPage />, { route: "/settings" });
      await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
      expect(urls.length).toBe(0);
    });

    it("never requests /v1/admin/account-sync for a non-admin", async () => {
      const urls: string[] = [];
      server.use(
        http.get(`${API_BASE}/v1/admin/account-sync`, ({ request }) => {
          urls.push(new URL(request.url).pathname);
          return HttpResponse.json({ last_requested: null, cooldown_until: null, providers: [] });
        }),
      );
      renderApp(<SettingsPage />, { route: "/settings" });
      await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
      expect(urls.length).toBe(0);
    });

    it("does not render anything while identity is still loading", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/me`, async () => {
          await delay(150);
          return HttpResponse.json(ME_ADMIN);
        }),
      );
      const { container } = renderApp(<SettingsPage />, { route: "/settings" });
      // Not yet resolved: no table, and no non-admin claim either.
      expect(container.querySelector("table")).toBeNull();
      expect(await screen.findByRole("table", { name: /api keys/i })).toBeInTheDocument();
    });

    it("shows an admin the table", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(await screen.findByRole("table", { name: /api keys/i })).toBeInTheDocument();
    });

    // Task 14: mounted above the key table for an admin.
    it("shows an admin the auto-approve toggle", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(
        await screen.findByRole("switch", { name: /auto-approve access requests/i }),
      ).toBeInTheDocument();
    });

    // Task 5: the manual sync section mounts below the SCIM section, inside the
    // same admin gate.
    it("mounts the account sync section for an admin", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(
        await screen.findByRole("heading", { name: "Cloud account sync" }),
      ).toBeInTheDocument();
    });
  });

  describe("table", () => {
    // Brief test: "renders keys with last_used and Never for unused keys".
    it("renders last_used as a relative time, and 'Never' for an unused key", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      // key-2 fixture carries last_used: null.
      const row = within(body.getByText("reports@example.org").closest("tr")!);
      expect(row.getByText(/never/i)).toBeInTheDocument();
      // key-1 has a real last_used and must not also say Never.
      const usedRow = within(body.getByText("ci-bot@example.org").closest("tr")!);
      expect(usedRow.queryByText(/never/i)).not.toBeInTheDocument();
    });

    function keysOverride(keys: Record<string, unknown>[]) {
      server.use(http.get(`${API_BASE}/v1/api-keys`, () => HttpResponse.json({ api_keys: keys })));
    }
    const BASE_KEY = {
      key_id: "key-x",
      owner_email: "x@example.com",
      scopes: ["audit:read"],
      created_at: "2026-08-01T09:00:00+00:00",
      revoked: false,
    };

    it("shows an Expires column and Active for an unexpired key", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const table = screen.getByRole("table", { name: /api keys/i });
      expect(within(table).getByRole("columnheader", { name: "Expires" })).toBeInTheDocument();
      const row = within(body.getByText("ci-bot@example.org").closest("tr")!);
      expect(row.getByText("Active")).toBeInTheDocument();
      expect(row.queryByText("Expired")).not.toBeInTheDocument();
    });

    it("labels a key whose expires_at has passed as Expired", async () => {
      asAdmin();
      keysOverride([{ ...BASE_KEY, last_used: null, expires_at: "2026-08-02T09:00:00+00:00" }]);
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const row = within(body.getByText("x@example.com").closest("tr")!);
      expect(row.getByText("Expired")).toBeInTheDocument();
      expect(row.queryByText("Active")).not.toBeInTheDocument();
    });

    it("labels a key with no expires_at as Expired (fail closed)", async () => {
      asAdmin();
      keysOverride([{ ...BASE_KEY, last_used: null }]);
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const row = within(body.getByText("x@example.com").closest("tr")!);
      expect(row.getByText("Expired")).toBeInTheDocument();
      expect(row.queryByText("Active")).not.toBeInTheDocument();
    });

    it("renders Never when last_used is absent from the record", async () => {
      asAdmin();
      keysOverride([{ ...BASE_KEY, expires_at: "2999-01-01T00:00:00+00:00" }]);
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const row = within(body.getByText("x@example.com").closest("tr")!);
      expect(row.getByText("Never")).toBeInTheDocument();
      expect(row.queryByText("—")).not.toBeInTheDocument();
    });

    it("shows the expiry in the minted-key panel", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      await screen.findByRole("table", { name: /api keys/i });
      await userEvent.click(screen.getByRole("button", { name: /new api key|create api key/i }));
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText(/keys expire 90 days after creation/i)).toBeInTheDocument();
      await userEvent.type(within(dialog).getByLabelText(/owner email/i), "new-owner@example.com");
      await userEvent.click(within(dialog).getByLabelText("audit:read"));
      await userEvent.click(within(dialog).getByRole("button", { name: /create key/i }));
      expect(await within(dialog).findByText(/^Expires /)).toBeInTheDocument();
    });

    it("renders scopes as badges", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const row = within(body.getByText("ci-bot@example.org").closest("tr")!);
      expect(row.getByText("requests:create")).toBeInTheDocument();
      expect(row.getByText("requests:read")).toBeInTheDocument();
    });

    // Brief test: "revoked keys hide the revoke action".
    it("renders a revoked key struck-through/muted with no Revoke button", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const revokedRow = body.getByText("old-integration@example.org").closest("tr")!;
      expect(within(revokedRow).queryByRole("button", { name: /revoke/i })).not.toBeInTheDocument();
      expect(within(revokedRow).getByText(/revoked/i)).toBeInTheDocument();

      // The brief pins BOTH "struck-through" AND "muted" — asserted directly
      // rather than inferred from the badge/button-absence above, which say
      // nothing about the row's own visual treatment.
      expect(revokedRow.className).toMatch(/opacity/);
      const ownerCell = within(revokedRow).getByText("old-integration@example.org");
      expect(ownerCell.className).toMatch(/line-through/);
      expect(ownerCell.className).toMatch(/text-ink-muted/);
    });

    it("offers Revoke on a live key", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const liveRow = body.getByText("ci-bot@example.org").closest("tr")!;
      expect(within(liveRow).getByRole("button", { name: /revoke/i })).toBeInTheDocument();
    });
  });

  describe("revoke", () => {
    // Brief test: "revoke asks for confirmation then calls the mutation".
    //
    // The discriminating assertion is that NO DELETE fires merely from
    // opening the dialog — a dialog appearing on screen proves nothing about
    // whether the mutation was withheld (AuditPage.test.tsx pins the same
    // shape via `urls.length === 0` for its render-vs-query gate).
    it("asks for confirmation before revoking, issuing no DELETE until confirmed", async () => {
      asAdmin();
      let deleteCount = 0;
      server.use(
        http.delete(`${API_BASE}/v1/api-keys/key-1`, () => {
          deleteCount += 1;
          return new HttpResponse(null, { status: 204 });
        }),
      );
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const liveRow = body.getByText("ci-bot@example.org").closest("tr")!;
      await userEvent.click(within(liveRow).getByRole("button", { name: /revoke/i }));

      const dialog = await screen.findByRole("dialog");
      expect(deleteCount).toBe(0);

      await userEvent.click(within(dialog).getByRole("button", { name: /^confirm revoke$/i }));
      await waitFor(() => expect(deleteCount).toBe(1));
    });

    it("calls the revoke mutation and invalidates the list on confirm", async () => {
      asAdmin();
      let deleteCalled = false;
      server.use(
        http.delete(`${API_BASE}/v1/api-keys/key-1`, () => {
          deleteCalled = true;
          return new HttpResponse(null, { status: 204 });
        }),
        http.get(`${API_BASE}/v1/api-keys`, () =>
          HttpResponse.json({
            api_keys: [
              {
                key_id: "key-1",
                owner_email: "ci-bot@example.org",
                scopes: ["requests:create"],
                created_at: "2026-08-01T09:00:00+00:00",
                last_used: null,
                revoked: deleteCalled,
              },
            ],
          }),
        ),
      );
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      const liveRow = body.getByText("ci-bot@example.org").closest("tr")!;
      await userEvent.click(within(liveRow).getByRole("button", { name: /revoke/i }));
      const dialog = await screen.findByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: /^confirm revoke$/i }));

      await waitFor(() => expect(deleteCalled).toBe(true));
      await waitFor(async () => {
        const refreshedRow = (await findTableBody()).getByText("ci-bot@example.org").closest("tr")!;
        expect(within(refreshedRow).queryByRole("button", { name: /revoke/i })).not.toBeInTheDocument();
      });
    });
  });

  describe("create dialog", () => {
    it("opens the create dialog from the page action", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      await screen.findByRole("table", { name: /api keys/i });
      await userEvent.click(screen.getByRole("button", { name: /new api key|create api key/i }));
      expect(await screen.findByRole("dialog")).toBeInTheDocument();
      expect(screen.getByLabelText(/owner email/i)).toBeInTheDocument();
    });

    /**
     * `CreateApiKeyDialog` is mounted UNCONDITIONALLY inside `SettingsPage`
     * (only `open` is toggled, not the mount itself) — so a create success's
     * `onSuccess` invalidation of `["api-keys"]` fires a real `GET
     * /v1/api-keys` refetch WHILE the reveal panel is still showing. If the
     * dialog were instead keyed/remounted on that refetch (a plausible
     * regression — e.g. keying it by the query's `dataUpdatedAt`), the panel
     * would unmount and the secret would vanish before the admin can copy it.
     * This pins the reveal panel surviving that exact refetch, end to end
     * through the real page, not just the dialog in isolation.
     */
    it("keeps the secret reveal panel visible through the list refetch it triggers", async () => {
      asAdmin();
      let getCalls = 0;
      server.use(
        http.get(`${API_BASE}/v1/api-keys`, () => {
          getCalls += 1;
          return HttpResponse.json({ api_keys: [] });
        }),
        http.post(`${API_BASE}/v1/api-keys`, async ({ request }) => {
          const body = (await request.json()) as { owner_email: string; scopes: string[] };
          return HttpResponse.json(
            {
              key_id: "key-new",
              owner_email: body.owner_email,
              scopes: body.scopes,
              created_at: "2026-08-11T00:00:00+00:00",
              api_key: "cab_pagelevelsecret",
            },
            { status: 201 },
          );
        }),
      );

      renderApp(<SettingsPage />, { route: "/settings" });
      // The empty-list fixture above means the page renders EmptyState, not
      // a <table> — "New API key" lives in the PageHeader action slot on
      // every list state, so waiting on it (rather than the table) works
      // whether the list starts empty or not.
      await screen.findByRole("button", { name: /new api key|create api key/i });
      const initialGetCalls = getCalls;

      await userEvent.click(screen.getByRole("button", { name: /new api key|create api key/i }));
      await screen.findByRole("dialog");
      await userEvent.type(screen.getByLabelText(/owner email/i), "new-owner@example.org");
      await userEvent.click(screen.getByLabelText("audit:read"));
      await userEvent.click(screen.getByRole("button", { name: /create key/i }));

      expect(await screen.findByText("cab_pagelevelsecret")).toBeInTheDocument();

      // The invalidation really did trigger a fresh GET (the discriminating
      // half — otherwise "still visible" would be true trivially because
      // nothing re-rendered the page underneath the panel).
      await waitFor(() => expect(getCalls).toBeGreaterThan(initialGetCalls));

      // ...and the secret is STILL on screen after that refetch resolves.
      expect(screen.getByText("cab_pagelevelsecret")).toBeInTheDocument();
      expect(screen.getByText(/this is the only time this key will be shown/i)).toBeInTheDocument();
    });
  });

  // Console roles: each section gates on its own level. A role holder is a
  // non-admin whose /v1/me reports per-area levels.
  describe("console role levels", () => {
    const SECTIONS = [
      ["api_keys", () => screen.findByRole("table", { name: /api keys/i })],
      ["rules", () => screen.findByRole("heading", { name: "Access rules" })],
      ["scim_tokens", () => screen.findByRole("heading", { name: "Identity provisioning" })],
      ["account_sync", () => screen.findByRole("heading", { name: "Cloud account sync" })],
    ] as const satisfies readonly (readonly [SettingsArea, () => Promise<HTMLElement>])[];

    function sectionPresent(area: SettingsArea): boolean {
      switch (area) {
        case "api_keys":
          return screen.queryByRole("table", { name: /api keys/i }) !== null;
        case "rules":
          return screen.queryByRole("heading", { name: "Access rules" }) !== null;
        case "scim_tokens":
          return screen.queryByRole("heading", { name: "Identity provisioning" }) !== null;
        case "account_sync":
          return screen.queryByRole("heading", { name: "Cloud account sync" }) !== null;
      }
    }

    // `SettingsArea`, not `ConsoleArea`: view areas have no Settings section.
    const WRITE_CONTROLS: Record<SettingsArea, () => HTMLElement[]> = {
      api_keys: () => [
        ...screen.queryAllByRole("button", { name: "New API key" }),
        ...screen.queryAllByRole("button", { name: "Revoke" }),
      ],
      rules: () => [
        ...screen.queryAllByRole("switch"),
        ...screen.queryAllByRole("button", { name: /new rule|^save$|^edit$|^delete$|move up|move down/i }),
        ...screen.queryAllByRole("combobox", { name: /default action/i }),
      ],
      scim_tokens: () => [
        ...screen.queryAllByRole("button", { name: "Mint token" }),
        ...screen.queryAllByRole("button", { name: "Revoke" }),
      ],
      account_sync: () => [...screen.queryAllByRole("button", { name: "Sync now" })],
    };

    it.each(SECTIONS)(
      "a %s reader sees only that section, without write controls",
      async (area, find) => {
        setMockIdentity(meWithPermissions({ [area]: "read" }));
        renderApp(<SettingsPage />, { route: "/settings" });
        await find();
        // Let sibling queries settle so a late write control would be caught.
        await waitFor(() => expect(document.querySelector("[aria-busy='true']")).toBeNull());
        for (const [other] of SECTIONS) {
          expect(sectionPresent(other)).toBe(other === area);
        }
        expect(WRITE_CONTROLS[area]()).toEqual([]);
      },
    );

    it.each([
      ["api_keys", "New API key"],
      ["rules", "New rule"],
      ["scim_tokens", "Mint token"],
      ["account_sync", "Sync now"],
    ] as const)("a %s editor sees its write controls", async (area, label) => {
      setMockIdentity(meWithPermissions({ [area]: "edit" }));
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(await screen.findByRole("button", { name: label })).toBeInTheDocument();
      if (area === "rules") {
        expect(
          await screen.findByRole("switch", { name: /auto-approve access requests/i }),
        ).toBeInTheDocument();
      }
    });

    it("an api_keys reader sees created_by but no revoke column", async () => {
      setMockIdentity(meWithPermissions({ api_keys: "read" }));
      renderApp(<SettingsPage />, { route: "/settings" });
      const body = await findTableBody();
      expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
      expect(screen.queryByRole("columnheader", { name: /actions/i })).not.toBeInTheDocument();
      // key-1 carries created_by; key-2 and key-3 do not and render no creator text.
      expect(body.getAllByText(/Created by/)).toHaveLength(1);
      expect(body.getByText("Created by creator@example.com")).toBeInTheDocument();
      expect(screen.getByRole("table", { name: /api keys/i }).textContent).not.toMatch(/undefined|null/);
    });

    describe("revoke is offered only on keys the role holder owns", () => {
      // Owns key-2 (reports@example.org) in the shared fixture, spelled with
      // different case; key-1 belongs to someone else.
      const keyHolder = () => ({
        ...meWithPermissions({ api_keys: "edit" }),
        email: "Reports@Example.Org",
      });
      const rowFor = (body: ReturnType<typeof within>, owner: string) =>
        within(body.getByText(owner).closest("tr")!);

      it("shows Revoke on the own row only, not on admin-owned or other-owner rows", async () => {
        setMockIdentity(keyHolder());
        server.use(
          http.get(`${API_BASE}/v1/api-keys`, () =>
            HttpResponse.json({
              api_keys: [
                ...API_KEYS,
                {
                  key_id: "key-admin",
                  owner_email: "admin@example.org",
                  scopes: ["config:write"],
                  created_at: "2026-08-06T12:00:00+00:00",
                  last_used: null,
                  revoked: false,
                },
              ],
            }),
          ),
        );
        renderApp(<SettingsPage />, { route: "/settings" });
        const body = await findTableBody();
        expect(rowFor(body, "reports@example.org").getByRole("button", { name: "Revoke" })).toBeInTheDocument();
        expect(rowFor(body, "admin@example.org").queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
        expect(rowFor(body, "ci-bot@example.org").queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
        expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(1);
      });

      it("revoking the own row sends DELETE and the mock answers 204", async () => {
        setMockIdentity(keyHolder());
        const statuses: number[] = [];
        server.events.on("response:mocked", ({ request, response }) => {
          if (request.method === "DELETE") statuses.push(response.status);
        });
        renderApp(<SettingsPage />, { route: "/settings" });
        const body = await findTableBody();
        await userEvent.click(rowFor(body, "reports@example.org").getByRole("button", { name: "Revoke" }));
        const dialog = await screen.findByRole("dialog");
        await userEvent.click(within(dialog).getByRole("button", { name: /^confirm revoke$/i }));
        await waitFor(() => expect(statuses).toEqual([204]));
      });

      it("the mock refuses a role holder deleting someone else's key with 403 not_authorized", async () => {
        setMockIdentity(keyHolder());
        const res = await fetch(`${API_BASE}/v1/api-keys/key-1`, { method: "DELETE" });
        expect(res.status).toBe(403);
        expect((await res.json()).code).toBe("not_authorized");
      });

      it("an admin still sees Revoke on every live row", async () => {
        asAdmin();
        renderApp(<SettingsPage />, { route: "/settings" });
        const body = await findTableBody();
        expect(rowFor(body, "reports@example.org").getByRole("button", { name: "Revoke" })).toBeInTheDocument();
        expect(rowFor(body, "ci-bot@example.org").getByRole("button", { name: "Revoke" })).toBeInTheDocument();
      });
    });

    it("a user with no area sees nothing and fires no settings request", async () => {
      const seen: string[] = [];
      const record = ({ request }: { request: Request }) => {
        seen.push(new URL(request.url).pathname);
        return HttpResponse.json({});
      };
      server.use(
        http.get(`${API_BASE}/v1/api-keys`, record),
        http.get(`${API_BASE}/v1/rules`, record),
        http.get(`${API_BASE}/v1/scim-tokens`, record),
        http.get(`${API_BASE}/v1/scim/health`, record),
        http.get(`${API_BASE}/v1/admin/account-sync`, record),
        http.get(`${API_BASE}/v1/config/auto-approve`, record),
      );
      setMockIdentity(meWithPermissions({}));
      const { container } = renderApp(<SettingsPage />, { route: "/settings" });
      await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
      await new Promise((r) => setTimeout(r, 50));
      expect(container).toBeEmptyDOMElement();
      expect(seen).toEqual([]);
    });

    it("a reader of one area fires no request for the other sections", async () => {
      const seen: string[] = [];
      const record = ({ request }: { request: Request }) => {
        seen.push(new URL(request.url).pathname);
        return HttpResponse.json({});
      };
      server.use(
        http.get(`${API_BASE}/v1/api-keys`, record),
        http.get(`${API_BASE}/v1/scim-tokens`, record),
        http.get(`${API_BASE}/v1/scim/health`, record),
        http.get(`${API_BASE}/v1/admin/account-sync`, record),
        http.get(`${API_BASE}/v1/config/auto-approve`, record),
      );
      setMockIdentity(meWithPermissions({ rules: "read" }));
      renderApp(<SettingsPage />, { route: "/settings" });
      await screen.findByRole("heading", { name: "Access rules" });
      await new Promise((r) => setTimeout(r, 50));
      expect(seen).toEqual(["/v1/config/auto-approve"]);
    });

    it("still shows the error state when identity fails", async () => {
      server.use(
        http.get(`${API_BASE}/v1/me`, () =>
          HttpResponse.json({ error: { code: "boom", message: "identity down" } }, { status: 500 }),
        ),
      );
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(await screen.findByRole("alert")).toBeInTheDocument();
    });

    it("a key manager's create dialog offers only requests:create and requests:read, owner fixed to self", async () => {
      const me = meWithPermissions({ api_keys: "edit" });
      setMockIdentity(me);
      renderApp(<SettingsPage />, { route: "/settings" });
      await userEvent.click(await screen.findByRole("button", { name: "New API key" }));
      const dialog = await screen.findByRole("dialog");
      const boxes = within(dialog).getAllByRole("checkbox");
      expect(boxes.map((b) => b.getAttribute("aria-label")).sort()).toEqual([
        "requests:create",
        "requests:read",
      ]);
      const owner = within(dialog).getByLabelText(/owner email/i) as HTMLInputElement;
      expect(owner.value).toBe(me.email);
      expect(owner).toHaveAttribute("readonly");
    });

    it("admin view is unchanged: every section and every write control", async () => {
      asAdmin();
      renderApp(<SettingsPage />, { route: "/settings" });
      expect(await screen.findByRole("button", { name: "New API key" })).toBeInTheDocument();
      expect(
        await screen.findByRole("switch", { name: /auto-approve access requests/i }),
      ).toBeInTheDocument();
      expect(await screen.findByRole("button", { name: "New rule" })).toBeInTheDocument();
      expect(await screen.findByRole("button", { name: "Mint token" })).toBeInTheDocument();
      expect(await screen.findByRole("button", { name: "Sync now" })).toBeInTheDocument();
      // Admin may still pick every scope and type any owner.
      await userEvent.click(screen.getByRole("button", { name: "New API key" }));
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getAllByRole("checkbox").length).toBe(4);
      expect(within(dialog).getByLabelText(/owner email/i)).not.toHaveAttribute("readonly");
    });

    it.each(["read", "edit"] as const)(
      "a rules %s holder's section receives the real provider list (scope=all answers 200)",
      async (level) => {
        const statuses: number[] = [];
        const bodies: string[][] = [];
        server.events.on("response:mocked", async ({ request, response }) => {
          if (new URL(request.url).pathname === "/v1/providers" && request.url.includes("scope=all")) {
            statuses.push(response.status);
            const body = (await response.clone().json()) as { items?: { id: string }[] };
            bodies.push((body.items ?? []).map((i) => i.id));
          }
        });
        try {
          setMockIdentity(meWithPermissions({ rules: level }));
          renderApp(<SettingsPage />, { route: "/settings" });
          await screen.findByRole("heading", { name: "Access rules" });
          await waitFor(() => expect(statuses.length).toBeGreaterThan(0));
          expect(statuses.every((s) => s === 200)).toBe(true);
          // aws-gov is not in the legacy fallback ids, so seeing it proves the real list.
          expect(bodies[0]).toContain("aws-gov");
        } finally {
          server.events.removeAllListeners();
        }
      },
    );

    it("an api_keys-only holder is refused providers scope=all by the mock", async () => {
      setMockIdentity(meWithPermissions({ api_keys: "edit" }));
      const res = await fetch(`${API_BASE}/v1/providers?scope=all`);
      expect(res.status).toBe(403);
      const open = await fetch(`${API_BASE}/v1/providers?scope=enabled`);
      expect(open.status).toBe(200);
    });
  });
});

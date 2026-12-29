// web/src/components/settings/__tests__/ScimProvisioningSection.test.tsx
//
// Task 16 — the Identity Provisioning section: SCIM health, the base URL an
// admin pastes into JumpCloud, and the token lifecycle
// (`GET/POST /v1/scim-tokens`, `DELETE /v1/scim-tokens/{token_id}`,
// `GET /v1/scim/health` — src/api/routers/scim_admin.py).
//
// THE SECRET IS SHOWN ONCE. `POST /v1/scim-tokens` is the only response that
// ever carries `scim_token`; `ScimTokenRecord` (the GET's item model) declares
// no such field, so the server cannot re-serve it. This section must not
// reintroduce on the client what the server refuses to hand back — hence the
// copy-once panel lifted from Phase 5's CreateApiKeyDialog, including the half
// that is easy to miss: `reset()` alone leaves the terminal mutation (secret
// attached) sitting in the MutationCache, so the cache entry is removed by
// mutationKey too.
//
// NO TRAILING SLASH on the base URL is a VERIFIED JumpCloud connector failure
// mode, not a style preference — asserted directly below.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";

import { renderApp } from "../../../test/render";
import { server } from "../../../mocks/server";
import { API_BASE, resetScimTokens, setMockIdentity } from "../../../mocks/handlers";
import { ME_ADMIN, ME_USER, SCIM_HEALTH, SCIM_TOKENS } from "../../../mocks/data";
import { ScimProvisioningSection } from "../ScimProvisioningSection";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
// Admin-only on all four routes; the section renders only inside SettingsPage's
// admin gate. See RulesSection.test.tsx for the same note.
beforeEach(() => setMockIdentity(ME_ADMIN));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetScimTokens();
});
afterAll(() => server.close());

const MINTED = "scim_tok-new_supersecretplaintext";

function mintReturns(token = MINTED) {
  server.use(
    http.post(`${API_BASE}/v1/scim-tokens`, () =>
      HttpResponse.json(
        { token_id: "tok-new", created_at: "2026-08-12T10:00:00+00:00", scim_token: token },
        { status: 201 },
      ),
    ),
  );
}

async function findTokenTable() {
  return screen.findByRole("table", { name: /scim tokens/i });
}

describe("ScimProvisioningSection", () => {
  describe("health", () => {
    it("renders the provisioning counts", async () => {
      renderApp(<ScimProvisioningSection />);
      expect(await screen.findByText(String(SCIM_HEALTH.user_count))).toBeInTheDocument();
      expect(screen.getByText(String(SCIM_HEALTH.group_count))).toBeInTheDocument();
      expect(screen.getByText(String(SCIM_HEALTH.active_user_count))).toBeInTheDocument();
    });

    // VERIFIED JumpCloud requirement: a trailing slash on the connector's Base
    // URL breaks provisioning. The value an admin copies must be exact.
    it("displays the SCIM base URL with no trailing slash", async () => {
      renderApp(<ScimProvisioningSection />);
      const url = await screen.findByText(SCIM_HEALTH.scim_base_url);
      expect(url.textContent).toBe(SCIM_HEALTH.scim_base_url);
      expect(url.textContent!.endsWith("/")).toBe(false);
    });

    it("offers a copy control for the base URL and notes the no-trailing-slash rule", async () => {
      renderApp(<ScimProvisioningSection />);
      await screen.findByText(SCIM_HEALTH.scim_base_url);
      expect(screen.getByRole("button", { name: /copy base url/i })).toBeInTheDocument();
      expect(screen.getByText(/trailing slash/i)).toBeInTheDocument();
    });

    it("prompts to mint a token when none is active", async () => {
      server.use(
        http.get(`${API_BASE}/v1/scim/health`, () =>
          HttpResponse.json({ ...SCIM_HEALTH, has_active_token: false }),
        ),
        http.get(`${API_BASE}/v1/scim-tokens`, () => HttpResponse.json({ items: [] })),
      );
      renderApp(<ScimProvisioningSection />);
      expect(await screen.findByText(/no active token/i)).toBeInTheDocument();
    });

    it("renders the error state when health fails", async () => {
      server.use(
        http.get(`${API_BASE}/v1/scim/health`, () =>
          HttpResponse.json(
            { code: "core_error", message: "health unavailable", request_id: "req-mock" },
            { status: 500 },
          ),
        ),
      );
      renderApp(<ScimProvisioningSection />);
      expect(await screen.findByText(/health unavailable/i)).toBeInTheDocument();
    });

    it("renders skeletons while loading", async () => {
      server.use(
        http.get(`${API_BASE}/v1/scim/health`, async () => {
          await delay(50);
          return HttpResponse.json(SCIM_HEALTH);
        }),
      );
      const { container } = renderApp(<ScimProvisioningSection />);
      await waitFor(() =>
        expect(container.querySelector('[aria-busy="true"]')).toBeInTheDocument(),
      );
    });
  });

  describe("token list", () => {
    it("shows token metadata", async () => {
      renderApp(<ScimProvisioningSection />);
      const table = await findTokenTable();
      await waitFor(() =>
        expect(within(table).getByText(SCIM_TOKENS[0].token_id)).toBeInTheDocument(),
      );
      // Both fixtures were minted by the same admin, so this is not unique.
      expect(within(table).getAllByText(SCIM_TOKENS[0].created_by).length).toBeGreaterThan(0);
    });

    it("shows the SCIM token's last use, and Never for an unused token", async () => {
      renderApp(<ScimProvisioningSection />);
      const table = await findTokenTable();
      expect(within(table).getByRole("columnheader", { name: "Last used" })).toBeInTheDocument();
      const used = await within(table).findByText(SCIM_TOKENS[0].token_id);
      // tok-1 was last used an hour before the fixture loaded.
      expect(within(used.closest("tr")!).getByText(/hour/i)).toBeInTheDocument();
      const unused = within(table).getByText(SCIM_TOKENS[1].token_id).closest("tr")!;
      expect(within(unused).getByText("Never")).toBeInTheDocument();
    });

    it("renders Never when last_used is null on a live token", async () => {
      server.use(
        http.get(`${API_BASE}/v1/scim-tokens`, () =>
          HttpResponse.json({ items: [{ ...SCIM_TOKENS[0], last_used: null }] }),
        ),
      );
      renderApp(<ScimProvisioningSection />);
      const table = await findTokenTable();
      const row = (await within(table).findByText(SCIM_TOKENS[0].token_id)).closest("tr")!;
      expect(within(row).getByText("Never")).toBeInTheDocument();
    });

    // THE "shown once" GUARANTEE, at the list. Even right after a mint — when
    // the plaintext is still reachable from this component's own mutation
    // result — no row may render it.
    //
    // DELIBERATELY USES THE DEFAULT HANDLER, not `mintReturns()`. Found by
    // mutation-testing this very assertion: the override returns a `token_id`
    // ("tok-new") that the token LIST never contains, so a component leaking
    // the secret into the row for the minted token still passed — there was no
    // such row for it to leak into, and the test proved nothing. The default
    // handler APPENDS the new token to the list, so the minted id genuinely
    // has a row here and a leak has somewhere to land.
    it("never renders a secret in the token list, even immediately after minting", async () => {
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));

      // The copy-once panel legitimately holds the plaintext right now. Read
      // it from the panel rather than hardcoding it, so this stays true if the
      // mock's token format changes.
      const panel = await screen.findByRole("dialog");
      const plaintext = within(panel)
        .getByText(/^scim_/)
        .textContent!;
      expect(plaintext).toContain("mocksecret");

      // The list has refetched and now includes the new token...
      await waitFor(() =>
        expect(
          within(screen.getByRole("table", { name: /scim tokens/i })).getAllByRole("row")
            .length,
        ).toBeGreaterThan(SCIM_TOKENS.length),
      );

      // ...and its row must carry METADATA ONLY.
      const table = screen.getByRole("table", { name: /scim tokens/i });
      expect(table.textContent).not.toContain(plaintext);
      expect(table.textContent).not.toContain("mocksecret");
    });

    it("renders the empty state when there are no tokens", async () => {
      server.use(http.get(`${API_BASE}/v1/scim-tokens`, () => HttpResponse.json({ items: [] })));
      renderApp(<ScimProvisioningSection />);
      expect(await screen.findByText(/no scim tokens/i)).toBeInTheDocument();
    });
  });

  describe("minting", () => {
    it("shows the plaintext token exactly once, in a copy-once panel", async () => {
      mintReturns();
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      expect(await screen.findByText(MINTED)).toBeInTheDocument();
    });

    it("warns that the token cannot be recovered", async () => {
      mintReturns();
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      await screen.findByText(MINTED);
      expect(screen.getByText(/only time|cannot be retrieved|cannot be recovered/i)).toBeInTheDocument();
    });

    it("offers a copy control for the minted token", async () => {
      mintReturns();
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      await screen.findByText(MINTED);
      const panel = screen.getByRole("dialog");
      expect(within(panel).getByRole("button", { name: /^copy$/i })).toBeInTheDocument();
    });

    // ONCE means once: dismissing the panel must make the plaintext
    // unrecoverable from the UI. Re-opening the mint flow shows a fresh form,
    // never the previous secret.
    it("never shows the token again after the panel is dismissed", async () => {
      mintReturns();
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      await screen.findByText(MINTED);
      await user.click(screen.getByRole("button", { name: /done/i }));

      await waitFor(() => expect(screen.queryByText(MINTED)).not.toBeInTheDocument());
      expect(document.body.textContent).not.toContain(MINTED);
    });

    // Phase 5's load-bearing finding, re-pinned here: `reset()` alone clears
    // only the OBSERVER's view — the underlying Mutation, with its terminal
    // `data.scim_token` still attached, stays in the MutationCache for its
    // whole gcTime unless something removes it by mutationKey.
    it("leaves no secret behind in the mutation cache after dismissal", async () => {
      mintReturns();
      const user = userEvent.setup();
      const { queryClient, unmount } = renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      await screen.findByText(MINTED);
      await user.click(screen.getByRole("button", { name: /done/i }));

      unmount();
      const cached = JSON.stringify(
        queryClient.getMutationCache().getAll().map((m) => m.state),
      );
      expect(cached).not.toContain(MINTED);
    });

    it("surfaces a mint failure without showing a token", async () => {
      server.use(
        http.post(`${API_BASE}/v1/scim-tokens`, () =>
          HttpResponse.json(
            { code: "not_authorized", message: "API keys cannot manage SCIM tokens", request_id: "req-mock" },
            { status: 403 },
          ),
        ),
      );
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      await findTokenTable();

      await user.click(screen.getByRole("button", { name: /mint token/i }));
      expect(await screen.findByText(/cannot manage scim tokens/i)).toBeInTheDocument();
    });
  });

  describe("revoking", () => {
    it("asks for confirmation and does not revoke on cancel", async () => {
      let revoked = false;
      server.use(
        http.delete(`${API_BASE}/v1/scim-tokens/:tokenId`, () => {
          revoked = true;
          return new HttpResponse(null, { status: 204 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      const table = await findTokenTable();
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.includes(SCIM_TOKENS[0].token_id))!;

      await user.click(within(row).getByRole("button", { name: /revoke/i }));
      const dialog = await screen.findByRole("dialog");
      expect(revoked).toBe(false);

      await user.click(within(dialog).getByRole("button", { name: /cancel/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(revoked).toBe(false);
    });

    it("revokes after confirmation and refreshes the list", async () => {
      const user = userEvent.setup();
      renderApp(<ScimProvisioningSection />);
      const table = await findTokenTable();
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.includes(SCIM_TOKENS[0].token_id))!;

      await user.click(within(row).getByRole("button", { name: /revoke/i }));
      const dialog = await screen.findByRole("dialog");
      await user.click(within(dialog).getByRole("button", { name: /confirm revoke/i }));

      await waitFor(() =>
        expect(screen.getByRole("table", { name: /scim tokens/i }).textContent).toContain(
          "Revoked",
        ),
      );
    });
  });
});

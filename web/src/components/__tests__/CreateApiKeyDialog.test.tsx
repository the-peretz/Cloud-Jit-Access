// web/src/components/__tests__/CreateApiKeyDialog.test.tsx
//
// Task 13 — the create-key dialog. Owner-email input + four scope checkboxes
// labeled EXACTLY by the wire scope name; submit disabled until email is
// non-empty and at least one scope is checked; on success the dialog swaps to
// a one-time secret reveal panel that must never re-appear or leak into
// storage once closed.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { QueryClient } from "@tanstack/react-query";
import { renderApp } from "../../test/render";
import { server } from "../../mocks/server";
import { API_BASE, resetApiKeys, setMockIdentity } from "../../mocks/handlers";
import { ME_ADMIN, ME_USER } from "../../mocks/data";
import { CreateApiKeyDialog } from "../CreateApiKeyDialog";
import { API_KEY_SCOPES } from "../../api/types";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetApiKeys();
});
afterAll(() => server.close());

function renderDialog(onOpenChange = vi.fn()) {
  setMockIdentity(ME_ADMIN);
  return { onOpenChange, ...renderApp(<CreateApiKeyDialog open onOpenChange={onOpenChange} allowedScopes={API_KEY_SCOPES} />) };
}

describe("CreateApiKeyDialog", () => {
  it("labels the four scope checkboxes with the exact wire scope names", () => {
    renderDialog();
    for (const scope of ["requests:create", "requests:read", "approvals:write", "audit:read"]) {
      expect(screen.getByLabelText(scope)).toBeInTheDocument();
    }
  });

  // Brief test: "create button is disabled until email and at least one scope are chosen".
  it("disables submit until email is non-empty and at least one scope is checked", async () => {
    renderDialog();
    const submit = screen.getByRole("button", { name: /create key/i });
    expect(submit).toBeDisabled();

    await userEvent.type(screen.getByLabelText(/owner email/i), "owner@example.org");
    expect(submit).toBeDisabled();

    await userEvent.click(screen.getByLabelText("requests:create"));
    expect(submit).toBeEnabled();

    // Unchecking the only checked scope disables it again.
    await userEvent.click(screen.getByLabelText("requests:create"));
    expect(submit).toBeDisabled();
  });

  it("stays disabled with scopes checked but a blank email", async () => {
    renderDialog();
    await userEvent.click(screen.getByLabelText("audit:read"));
    expect(screen.getByRole("button", { name: /create key/i })).toBeDisabled();
  });

  // Brief test: "submits the checked scopes only".
  it("submits only the checked scopes", async () => {
    renderDialog();
    let sentBody: { owner_email?: string; scopes?: string[] } | null = null;
    server.use(
      http.post(`${API_BASE}/v1/api-keys`, async ({ request }) => {
        sentBody = (await request.json()) as typeof sentBody;
        return HttpResponse.json(
          {
            key_id: "key-new",
            owner_email: sentBody!.owner_email,
            scopes: sentBody!.scopes,
            created_at: "2026-08-11T00:00:00+00:00",
            api_key: "cab_supersecret123",
          },
          { status: 201 },
        );
      }),
    );

    await userEvent.type(screen.getByLabelText(/owner email/i), "owner@example.org");
    await userEvent.click(screen.getByLabelText("requests:create"));
    await userEvent.click(screen.getByLabelText("audit:read"));
    await userEvent.click(screen.getByRole("button", { name: /create key/i }));

    await waitFor(() => expect(sentBody).not.toBeNull());
    expect(sentBody).toEqual({
      owner_email: "owner@example.org",
      scopes: ["requests:create", "audit:read"],
    });
  });

  // Brief test: "shows the new secret exactly once and clears it on close".
  describe("the one-time secret reveal", () => {
    /**
     * The mock's key id increments across the whole test file (module-level
     * counter in handlers.ts, mirroring the real server never reusing an id),
     * so the returned secret string is READ from the DOM rather than
     * hardcoded — pinning an exact `cab_mocksecret_key-101` would make this
     * suite's pass/fail depend on execution order across unrelated tests.
     */
    async function createAKey(): Promise<string> {
      await userEvent.type(screen.getByLabelText(/owner email/i), "owner@example.org");
      await userEvent.click(screen.getByLabelText("requests:create"));
      await userEvent.click(screen.getByRole("button", { name: /create key/i }));
      const secretEl = await screen.findByText(/^cab_mocksecret_key-\d+$/);
      return secretEl.textContent ?? "";
    }

    it("reveals the secret with a copy button and the once-only warning", async () => {
      renderDialog();
      const secret = await createAKey();
      expect(secret).toMatch(/^cab_mocksecret_key-\d+$/);
      expect(screen.getByText(/this is the only time this key will be shown/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /copy/i })).toBeInTheDocument();
      // The form itself is gone — the panel REPLACES it, not layers over it.
      expect(screen.queryByLabelText(/owner email/i)).not.toBeInTheDocument();
    });

    it("clears the secret from the DOM once the panel is closed", async () => {
      renderDialog();
      const secret = await createAKey();
      await userEvent.click(screen.getByRole("button", { name: /^done$/i }));
      expect(screen.queryByText(secret)).not.toBeInTheDocument();
      expect(screen.queryByText(/this is the only time this key will be shown/i)).not.toBeInTheDocument();
    });

    // Brief test: "never writes the secret to localStorage".
    it("never writes the secret to localStorage or sessionStorage", async () => {
      const localSpy = vi.spyOn(Storage.prototype, "setItem");
      renderDialog();
      const secret = await createAKey();
      await userEvent.click(screen.getByRole("button", { name: /^done$/i }));

      for (const call of localSpy.mock.calls) {
        expect(call.join(" ")).not.toContain(secret);
      }
      localSpy.mockRestore();
    });

    /**
     * A DOM-only assertion here proves nothing: `handleClose` also calls
     * `onOpenChange(false)`, which unmounts the dialog regardless of what
     * happened to the mutation cache, so the secret would be absent from the
     * DOM either way. `renderApp` also builds a FRESH QueryClient per call by
     * default — so without exposing it, no test in this file could observe
     * the MutationCache at all. This test takes the client explicitly and
     * reads `getMutationCache()` directly.
     *
     * Discriminates for real, verified both directions:
     *  - With the `getMutationCache().remove(...)` loop deleted from
     *    `CreateApiKeyDialog.handleClose` (leaving `reset()` in place), this
     *    test FAILS: `reset()` only clears the OBSERVER's own view
     *    (`MutationObserver.reset()` in `@tanstack/query-core` does
     *    `this.#currentMutation = undefined` and nothing else) — the
     *    underlying `Mutation` object, with `state.data.api_key` still
     *    attached, remains in `getMutationCache().getAll()`.
     *  - With the removal loop restored, this test PASSES — it is the loop,
     *    not `reset()`, that this specific assertion discriminates on.
     *    `reset()` is kept anyway because it is what clears the data the
     *    COMPONENT reads on its next render (see the file header); this test
     *    only pins the cache side, which is the half `reset()` cannot cover.
     */
    it("clears the mutation cache of the secret once the panel closes", async () => {
      const queryClient = new QueryClient({
        defaultOptions: { queries: { retry: false, staleTime: 0, refetchOnWindowFocus: false } },
      });
      setMockIdentity(ME_ADMIN);
      renderApp(<CreateApiKeyDialog open onOpenChange={vi.fn()} allowedScopes={API_KEY_SCOPES} />, { queryClient });

      const secret = await createAKey();
      expect(secret).toMatch(/^cab_/);

      // Before close: the mutation genuinely holds the secret in the cache —
      // proves the assertion below is discriminating, not vacuous.
      const beforeClose = queryClient
        .getMutationCache()
        .getAll()
        .some((m) => JSON.stringify(m.state.data).includes(secret));
      expect(beforeClose).toBe(true);

      await userEvent.click(screen.getByRole("button", { name: /^done$/i }));

      const afterClose = queryClient
        .getMutationCache()
        .getAll()
        .some((m) => JSON.stringify(m.state.data).includes(secret));
      expect(afterClose).toBe(false);
    });
  });

  it("calls onOpenChange(false) when Cancel is clicked before any submission", async () => {
    const { onOpenChange } = renderDialog();
    await userEvent.click(screen.getByRole("button", { name: /cancel/i }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});

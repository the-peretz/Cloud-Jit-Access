// web/src/components/settings/__tests__/AccountSyncSection.test.tsx
//
// Manual account sync: the "Sync now" control and per-provider status on
// Settings (`GET/POST /v1/admin/account-sync`). Admin-only; the section mounts
// inside SettingsPage's admin gate, so the setup mirrors ScimProvisioningSection.
import { screen, waitFor, within } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";

import { renderApp } from "../../../test/render";
import { server } from "../../../mocks/server";
import { API_BASE, resetAccountSync, setMockIdentity } from "../../../mocks/handlers";
import { ACCOUNT_SYNC_STATUS, ME_ADMIN, ME_USER } from "../../../mocks/data";
import type { AccountSyncStatus } from "../../../api/types";
import { ADMIN_PERMISSIONS_QUERY_KEY } from "../../../api/directory";
import { AccountSyncSection } from "../AccountSyncSection";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
beforeEach(() => setMockIdentity(ME_ADMIN));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetAccountSync();
});
afterAll(() => server.close());

function futureIso(ms: number): string {
  return new Date(Date.now() + ms).toISOString();
}

function serveStatus(status: AccountSyncStatus) {
  server.use(http.get(`${API_BASE}/v1/admin/account-sync`, () => HttpResponse.json(status)));
}

describe("AccountSyncSection", () => {
  it("shows each provider's last sync and an enabled Sync now button", async () => {
    renderApp(<AccountSyncSection />);
    expect(await screen.findByRole("heading", { name: "Cloud account sync" })).toBeInTheDocument();
    expect(await screen.findByText("AWS")).toBeInTheDocument();
    expect(screen.getByText("Tencent Cloud")).toBeInTheDocument();
    expect(screen.getAllByText(/last synced/i)).toHaveLength(ACCOUNT_SYNC_STATUS.providers.length);
    expect(screen.getByRole("button", { name: /sync now/i })).toBeEnabled();
  });

  it("queues a sync, confirms inline and disables the button for the cooldown", async () => {
    const user = userEvent.setup();
    renderApp(<AccountSyncSection />);
    await user.click(await screen.findByRole("button", { name: /sync now/i }));

    expect(await screen.findByRole("status")).toHaveTextContent(
      "Sync queued — usually finishes within a few minutes.",
    );
    expect(screen.getByRole("button", { name: /sync now/i })).toBeDisabled();
    expect(screen.getByText(/Available again at/)).toBeInTheDocument();
  });

  it("renders a failed provider as an alert", async () => {
    serveStatus({
      ...ACCOUNT_SYNC_STATUS,
      providers: [
        ACCOUNT_SYNC_STATUS.providers[0],
        {
          provider: "tencent",
          display_name: "Tencent Cloud",
          status: "failed",
          at: "2026-10-18T09:00:00+00:00",
          details: { stage: "accounts" },
        },
      ],
    });
    renderApp(<AccountSyncSection />);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText(/Tencent Cloud: last sync failed/)).toBeInTheDocument();
    expect(within(alert).getByText(/\(stage: accounts\)/)).toBeInTheDocument();
  });

  it("shows the server's 409 message as an alert and keeps the button disabled", async () => {
    // The console does not know about the cooldown yet (another admin queued
    // the sync), so the first GET reports none; the 409 then arrives and the
    // settle-invalidated GET reports the window.
    const retryAt = futureIso(240_000);
    let rejected = false;
    server.use(
      http.post(`${API_BASE}/v1/admin/account-sync`, () => {
        rejected = true;
        return HttpResponse.json(
          {
            code: "sync_cooldown",
            message: `A sync was requested recently; try again after ${retryAt}`,
            request_id: "req-mock",
          },
          { status: 409 },
        );
      }),
      http.get(`${API_BASE}/v1/admin/account-sync`, () =>
        HttpResponse.json({
          ...ACCOUNT_SYNC_STATUS,
          cooldown_until: rejected ? retryAt : null,
        }),
      ),
    );
    const user = userEvent.setup();
    renderApp(<AccountSyncSection />);
    await user.click(await screen.findByRole("button", { name: /sync now/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(`try again after ${retryAt}`);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /sync now/i })).toBeDisabled(),
    );
  });

  it("is disabled on load when the server reports an active cooldown", async () => {
    serveStatus({ ...ACCOUNT_SYNC_STATUS, cooldown_until: futureIso(240_000) });
    renderApp(<AccountSyncSection />);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /sync now/i })).toBeDisabled(),
    );
    expect(screen.getByText(/Available again at/)).toBeInTheDocument();
  });

  // Proves the POST floor reaches the poll, not just the local "running" text:
  // the GET never catches up, so the only way to see more GETs than the initial
  // load plus the settle refetch is the 5 s refetchInterval.
  it("polls using the POST response when the GET has not caught up", async () => {
    const stale = new Date(Date.now() - 3_600_000).toISOString();
    let getCount = 0;
    server.use(
      http.get(`${API_BASE}/v1/admin/account-sync`, () => {
        getCount += 1;
        return HttpResponse.json({
          last_requested: null,
          cooldown_until: null,
          providers: ACCOUNT_SYNC_STATUS.providers.map((p) => ({ ...p, at: stale })),
        });
      }),
    );
    const user = userEvent.setup();
    renderApp(<AccountSyncSection />);
    await user.click(await screen.findByRole("button", { name: /sync now/i }));
    const afterClick = getCount;

    expect(
      await screen.findByText("Sync running — this panel refreshes automatically."),
    ).toBeInTheDocument();
    // Two more GETs than the click left behind: the settle refetch and a 5 s poll,
    // or two polls. Without polling this never grows past the settle refetch.
    await waitFor(() => expect(getCount).toBeGreaterThanOrEqual(afterClick + 2), {
      timeout: 12_000,
    });
  }, 20_000);

  describe("catalog refresh after a completed sync", () => {
    const oldAt = "2026-10-18T08:00:00+00:00";
    const newAt = "2026-10-18T09:00:00+00:00";
    const statusAt = (at: string): AccountSyncStatus => ({
      ...ACCOUNT_SYNC_STATUS,
      providers: ACCOUNT_SYNC_STATUS.providers.map((p) => ({ ...p, at })),
    });

    function makeClient() {
      const queryClient = new QueryClient({
        defaultOptions: { queries: { retry: false, staleTime: 0, refetchOnWindowFocus: false } },
      });
      const spy = vi.spyOn(queryClient, "invalidateQueries");
      const keys = () => spy.mock.calls.map((c) => c[0]?.queryKey);
      return { queryClient, keys };
    }

    it("does not invalidate accounts on the initial load", async () => {
      const { queryClient, keys } = makeClient();
      serveStatus(statusAt(oldAt));
      renderApp(<AccountSyncSection />, { queryClient });
      expect(await screen.findByText("AWS")).toBeInTheDocument();
      expect(keys()).not.toContainEqual(["accounts"]);
      expect(keys()).not.toContainEqual(ADMIN_PERMISSIONS_QUERY_KEY);
    });

    it("invalidates accounts and the admin catalog when a newer completed result arrives", async () => {
      const { queryClient, keys } = makeClient();
      serveStatus(statusAt(oldAt));
      renderApp(<AccountSyncSection />, { queryClient });
      expect(await screen.findByText("AWS")).toBeInTheDocument();

      serveStatus(statusAt(newAt));
      await queryClient.invalidateQueries({ queryKey: ["account-sync"] });

      await waitFor(() => expect(keys()).toContainEqual(["accounts"]));
      expect(keys()).toContainEqual(ADMIN_PERMISSIONS_QUERY_KEY);
    });

    it("does not invalidate when a refetch returns the same results", async () => {
      const { queryClient, keys } = makeClient();
      serveStatus(statusAt(oldAt));
      renderApp(<AccountSyncSection />, { queryClient });
      expect(await screen.findByText("AWS")).toBeInTheDocument();
      await queryClient.invalidateQueries({ queryKey: ["account-sync"] });
      await screen.findByText("AWS");
      expect(keys()).not.toContainEqual(["accounts"]);
    });
  });
});

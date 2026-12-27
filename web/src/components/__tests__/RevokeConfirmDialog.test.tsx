// web/src/components/__tests__/RevokeConfirmDialog.test.tsx
//
// Task 10 — revoke requires confirmation, showing the account/role/user being
// revoked. Reason is OPTIONAL (unlike deny). Does not mutate until confirmed.
//
// Uses the REAL useRevokeGrant hook against a mocked ApiClient (same idiom as
// hooks/__tests__/mutations.test.tsx) so isPending/isError transitions are
// genuinely exercised.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { RevokeConfirmDialog } from "../RevokeConfirmDialog";
import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";
import type { Grant } from "../../api/types";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    revokeGrant: vi.fn().mockResolvedValue({ request_id: "r-4001", status: "revoked" }),
    ...overrides,
  } as unknown as ApiClient;
}

const GRANT: Grant = {
  request_id: "r-4001",
  requester: "bob@example.org",
  provider: "tencent",
  account_id: "200000000001",
  account_name: "tencent-prod",
  role: "AdminPermissions",
  status: "granted",
  granted_at: "2026-08-10T09:00:00+00:00",
  expires_at: "2026-08-10T21:00:00+00:00",
  source: "slack",
};

function renderDialog({
  onOpenChange = vi.fn(),
  api = makeClient(),
  client,
  grant = GRANT,
  open = true,
}: {
  onOpenChange?: (open: boolean) => void;
  api?: ApiClient;
  client?: QueryClient;
  grant?: Grant;
  open?: boolean;
} = {}) {
  const queryClient = client ?? new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return {
    queryClient,
    api,
    onOpenChange,
    ...render(
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>
          <button type="button">trigger</button>
          <RevokeConfirmDialog grant={grant} open={open} onOpenChange={onOpenChange} />
        </ApiTestProvider>
      </QueryClientProvider>,
    ),
  };
}

describe("RevokeConfirmDialog", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders nothing when closed", () => {
    renderDialog({ open: false });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows the account, role, and user being revoked", () => {
    renderDialog();
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("bob@example.org");
    expect(dialog).toHaveTextContent("tencent-prod");
    expect(dialog).toHaveTextContent("200000000001");
    expect(dialog).toHaveTextContent("AdminPermissions");
  });

  it("does not mutate until confirmed", () => {
    const api = makeClient();
    renderDialog({ api });
    expect(api.revokeGrant).not.toHaveBeenCalled();
  });

  it("forwards an optional reason when provided", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ api });
    await user.type(screen.getByRole("textbox"), "Compromised key");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => expect(api.revokeGrant).toHaveBeenCalledWith("r-4001", "Compromised key"));
  });

  it("omits reason entirely when blank, never sending an empty string", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ api });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => expect(api.revokeGrant).toHaveBeenCalledWith("r-4001", undefined));
  });

  it("omits reason when whitespace-only", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ api });
    await user.type(screen.getByRole("textbox"), "   ");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => expect(api.revokeGrant).toHaveBeenCalledWith("r-4001", undefined));
  });

  it("disables buttons while pending", async () => {
    let resolveRevoke: (v: { request_id: string; status: string }) => void = () => {};
    const api = makeClient({
      revokeGrant: vi.fn().mockImplementation(
        () => new Promise((resolve) => { resolveRevoke = resolve; }),
      ),
    });
    const user = userEvent.setup();
    renderDialog({ api });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /confirm/i })).toBeDisabled();
      expect(screen.getByRole("button", { name: /cancel/i })).toBeDisabled();
    });
    resolveRevoke({ request_id: "r-4001", status: "revoked" });
  });

  it("a 409 error is handled: verbatim message and requests/grants refetch", async () => {
    const api = makeClient({
      revokeGrant: vi.fn().mockRejectedValue(
        Object.assign(new Error("Grant is no longer active"), {
          code: "invalid_state",
          requestId: "req-conflict-3",
          status: 409,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderDialog({ api, client });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Grant is no longer active/)).toBeInTheDocument();
    expect(screen.getByText(/invalid_state/)).toBeInTheDocument();
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
      expect(keys).toContain("grants");
    });
  });

  it("a 503 transient error says it's retryable and does NOT invalidate requests/grants", async () => {
    const api = makeClient({
      revokeGrant: vi.fn().mockRejectedValue(
        Object.assign(new Error("The provider is temporarily unavailable"), {
          code: "transient",
          requestId: "req-503",
          status: 503,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderDialog({ api, client });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/temporarily unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/retry/i)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).not.toContain("requests");
    expect(keys).not.toContain("grants");
  });

  it("on a 404 not_found, shows the message and refetches so the row reconciles", async () => {
    const api = makeClient({
      revokeGrant: vi.fn().mockRejectedValue(
        Object.assign(new Error("Grant not found"), {
          code: "not_found",
          requestId: "req-404",
          status: 404,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderDialog({ api, client });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Grant not found/)).toBeInTheDocument();
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
      expect(keys).toContain("grants");
    });
  });

  it("on a 403 not_authorized, surfaces it honestly and invalidates identity, not the lists", async () => {
    const api = makeClient({
      revokeGrant: vi.fn().mockRejectedValue(
        Object.assign(new Error("Administrator privileges are required"), {
          code: "not_authorized",
          requestId: "req-403",
          status: 403,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderDialog({ api, client });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Administrator privileges are required/)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("me");
    expect(keys).not.toContain("requests");
  });

  it("closes on Escape without mutating", async () => {
    const onOpenChange = vi.fn();
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ onOpenChange, api });
    await user.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(api.revokeGrant).not.toHaveBeenCalled();
  });

  it("closes on success", async () => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    renderDialog({ onOpenChange });
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
  });

  describe("revoke_queued (pool-account grants)", () => {
    const QUEUED = "Revocation queued \u2014 it will complete within a few minutes";
    const queuedApi = () =>
      makeClient({
        revokeGrant: vi.fn().mockResolvedValue({ request_id: "r-4001", status: "revoke_queued" }),
      });

    it("shows the queued message instead of closing as if the revoke finished", async () => {
      const onOpenChange = vi.fn();
      const user = userEvent.setup();
      renderDialog({ onOpenChange, api: queuedApi() });
      await user.click(screen.getByRole("button", { name: /confirm/i }));
      expect(await screen.findByText(QUEUED)).toBeInTheDocument();
      expect(onOpenChange).not.toHaveBeenCalled();
      expect(screen.queryByRole("button", { name: /confirm/i })).not.toBeInTheDocument();
    });

    it("invalidates the grants query", async () => {
      const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const invalidate = vi.spyOn(client, "invalidateQueries");
      const user = userEvent.setup();
      renderDialog({ client, api: queuedApi() });
      await user.click(screen.getByRole("button", { name: /confirm/i }));
      await screen.findByText(QUEUED);
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("grants");
    });

    it("closes from the Done button and does not leak the message into the next open", async () => {
      const onOpenChange = vi.fn();
      const user = userEvent.setup();
      const { rerender, queryClient, api } = renderDialog({ onOpenChange, api: queuedApi() });
      await user.click(screen.getByRole("button", { name: /confirm/i }));
      await screen.findByText(QUEUED);
      await user.click(screen.getByRole("button", { name: /^done$/i }));
      expect(onOpenChange).toHaveBeenCalledWith(false);
      const tree = (open: boolean) => (
        <QueryClientProvider client={queryClient}>
          <ApiTestProvider client={api}>
            <RevokeConfirmDialog grant={GRANT} open={open} onOpenChange={onOpenChange} />
          </ApiTestProvider>
        </QueryClientProvider>
      );
      rerender(tree(false));
      rerender(tree(true));
      expect(screen.queryByText(QUEUED)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: /confirm/i })).toBeInTheDocument();
    });

    it("a completed revoke still closes immediately and shows no queued message", async () => {
      const onOpenChange = vi.fn();
      const user = userEvent.setup();
      renderDialog({ onOpenChange });
      await user.click(screen.getByRole("button", { name: /confirm/i }));
      await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
      expect(screen.queryByText(QUEUED)).not.toBeInTheDocument();
    });
  });

  it("traps Tab within the dialog", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = screen.getByRole("dialog");
    const focusable = dialog.querySelectorAll("button, textarea");
    const last = focusable[focusable.length - 1] as HTMLElement;
    last.focus();
    await user.tab();
    expect(dialog.contains(document.activeElement)).toBe(true);
  });

  it("traps Shift+Tab within the dialog", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = screen.getByRole("dialog");
    const focusable = dialog.querySelectorAll("button, textarea");
    const first = focusable[0] as HTMLElement;
    first.focus();
    await user.tab({ shift: true });
    expect(dialog.contains(document.activeElement)).toBe(true);
  });
});

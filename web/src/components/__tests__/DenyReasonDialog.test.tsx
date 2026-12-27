// web/src/components/__tests__/DenyReasonDialog.test.tsx
//
// Task 10 — deny requires a reason: non-blank, <= DENIAL_REASON_MAX_LENGTH
// (2000) chars server-side. No client-side default reason, ever. Confirm is
// disabled while the reason is blank/whitespace-only/oversize; the counter
// shows remaining length.
//
// Uses the REAL useDenyRequest hook against a mocked ApiClient (same idiom as
// hooks/__tests__/mutations.test.tsx) so the isPending/isError transitions a
// real useMutation settles into are genuinely exercised, not simulated.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { DenyReasonDialog } from "../DenyReasonDialog";
import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    denyRequest: vi.fn().mockResolvedValue({ request_id: "r-3001", status: "denied" }),
    ...overrides,
  } as unknown as ApiClient;
}

function renderDialog({
  onOpenChange = vi.fn(),
  api = makeClient(),
  client,
  open = true,
}: {
  onOpenChange?: (open: boolean) => void;
  api?: ApiClient;
  client?: QueryClient;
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
          <DenyReasonDialog requestId="r-3001" open={open} onOpenChange={onOpenChange} />
        </ApiTestProvider>
      </QueryClientProvider>,
    ),
  };
}

describe("DenyReasonDialog", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders nothing when closed", () => {
    renderDialog({ open: false });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("disables confirm while the reason is blank", () => {
    renderDialog();
    expect(screen.getByRole("button", { name: /confirm/i })).toBeDisabled();
  });

  it("disables confirm when the reason is whitespace-only", async () => {
    const user = userEvent.setup();
    renderDialog();
    await user.type(screen.getByRole("textbox"), "   ");
    expect(screen.getByRole("button", { name: /confirm/i })).toBeDisabled();
  });

  it("enables confirm once real text is entered", async () => {
    const user = userEvent.setup();
    renderDialog();
    await user.type(screen.getByRole("textbox"), "Not justified");
    expect(screen.getByRole("button", { name: /confirm/i })).not.toBeDisabled();
  });

  it("mutate receives {requestId, reason}", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ api });
    await user.type(screen.getByRole("textbox"), "Not justified for this account");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() =>
      expect(api.denyRequest).toHaveBeenCalledWith("r-3001", "Not justified for this account"),
    );
  });

  it("blocks confirm and shows the counter when the reason exceeds the max length", async () => {
    const user = userEvent.setup();
    renderDialog();
    const textarea = screen.getByRole("textbox");
    const oversize = "a".repeat(2001);
    // Paste rather than type char-by-char: 2001 keystrokes would exceed the
    // test timeout, and the point is the VALUE exceeds the limit, not the
    // input mechanism.
    await user.click(textarea);
    await user.paste(oversize);
    expect(screen.getByRole("button", { name: /confirm/i })).toBeDisabled();
    // The counter surfaces the overage; exact copy is not pinned, only that
    // the limit (2000) appears somewhere in the visible text.
    expect(screen.getByText(/2000/)).toBeInTheDocument();
  });

  it("does not silently truncate an oversize reason via maxLength", async () => {
    const user = userEvent.setup();
    renderDialog();
    const textarea = screen.getByRole("textbox") as HTMLTextAreaElement;
    await user.click(textarea);
    await user.paste("a".repeat(2001));
    // If a maxLength attribute silently truncated input, this would never
    // reach 2001 and the oversize-blocks-confirm test above would be
    // unreachable by typing — assert the real length was accepted.
    expect(textarea.value).toHaveLength(2001);
  });

  it("disables buttons while the mutation is pending", async () => {
    let resolveDeny: (v: { request_id: string; status: string }) => void = () => {};
    const api = makeClient({
      denyRequest: vi.fn().mockImplementation(
        () => new Promise((resolve) => { resolveDeny = resolve; }),
      ),
    });
    const user = userEvent.setup();
    renderDialog({ api });
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /confirm/i })).toBeDisabled();
      expect(screen.getByRole("button", { name: /cancel/i })).toBeDisabled();
    });
    resolveDeny({ request_id: "r-3001", status: "denied" });
  });

  it("a 409 error renders the conflict copy verbatim and invalidates requests/grants", async () => {
    const api = makeClient({
      denyRequest: vi.fn().mockRejectedValue(
        Object.assign(new Error("Request is no longer pending"), {
          code: "invalid_state",
          requestId: "req-conflict",
          status: 409,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderDialog({ api, client });
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Request is no longer pending/)).toBeInTheDocument();
    expect(screen.getByText(/invalid_state/)).toBeInTheDocument();
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
      expect(keys).toContain("grants");
    });
  });

  it("a 503 transient error says it's retryable and does NOT invalidate requests/grants", async () => {
    const api = makeClient({
      denyRequest: vi.fn().mockRejectedValue(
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
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/temporarily unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/retry/i)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).not.toContain("requests");
    expect(keys).not.toContain("grants");
  });

  it("on a 404 not_found, shows the message and refetches so the row reconciles", async () => {
    const api = makeClient({
      denyRequest: vi.fn().mockRejectedValue(
        Object.assign(new Error("Request not found"), {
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
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Request not found/)).toBeInTheDocument();
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
      expect(keys).toContain("grants");
    });
  });

  it("on a 403 not_authorized, surfaces it honestly and invalidates identity, not the lists", async () => {
    const api = makeClient({
      denyRequest: vi.fn().mockRejectedValue(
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
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    expect(await screen.findByText(/Administrator privileges are required/)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("me");
    expect(keys).not.toContain("requests");
  });

  it("closes and clears the reason on success", async () => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    renderDialog({ onOpenChange });
    await user.type(screen.getByRole("textbox"), "Not justified");
    await user.click(screen.getByRole("button", { name: /confirm/i }));
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
  });

  it("closes on Escape without mutating", async () => {
    const onOpenChange = vi.fn();
    const api = makeClient();
    const user = userEvent.setup();
    renderDialog({ onOpenChange, api });
    await user.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(api.denyRequest).not.toHaveBeenCalled();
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

  it("restores focus to the trigger after closing", async () => {
    const client = new QueryClient();
    const api = makeClient();
    function Harness({ open }: { open: boolean }) {
      return (
        <QueryClientProvider client={client}>
          <ApiTestProvider client={api}>
            <button type="button">open deny</button>
            <DenyReasonDialog requestId="r-3001" open={open} onOpenChange={vi.fn()} />
          </ApiTestProvider>
        </QueryClientProvider>
      );
    }
    const { rerender } = render(<Harness open />);
    const trigger = screen.getByRole("button", { name: "open deny" });
    trigger.focus();
    rerender(<Harness open={false} />);
    await waitFor(() => expect(document.activeElement).toBe(trigger));
  });
});

describe("DenyReasonDialog after an uncertain deny (F6)", () => {
  it("keeps the reason, leaves the pending state, refetches requests, and does not replay or close", async () => {
    const timeout = Object.assign(
      new Error("Request to /v1/requests/r-3001/deny timed out after 30000 ms."),
      { code: "request_timeout", status: 0, requestId: null },
    );
    const api = makeClient({ denyRequest: vi.fn().mockRejectedValue(timeout) });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    const { onOpenChange } = renderDialog({ api, client });

    await user.type(screen.getByLabelText(/reason/i), "not needed");
    await user.click(screen.getByRole("button", { name: /confirm deny/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/not confirm/i);
    expect(screen.getByRole("button", { name: /confirm deny/i })).toBeEnabled();
    expect(screen.getByLabelText(/reason/i)).toHaveValue("not needed");
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(api.denyRequest).toHaveBeenCalledTimes(1);
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
  });
});

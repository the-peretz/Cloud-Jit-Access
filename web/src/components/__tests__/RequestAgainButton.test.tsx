// web/src/components/__tests__/RequestAgainButton.test.tsx
//
// Task 9. "Request again" mirrors the Slack button's semantics exactly (spec
// §3, §6): one click creates a FRESH request through the normal approval
// flow, carrying the original provider/account/role and the original
// justification prefixed "Re-request: ". It never re-grants.
//
// IDEMPOTENCY, round 2 (code review). A repeat activation of the SAME click
// (held Enter, slow re-render) must NOT create two distinct requests, so the
// key is held in a ref exactly like NewRequestDialog's: minted lazily on
// first click, reused verbatim on a repeat before success lands, and cleared
// only once the mutation succeeds — so the NEXT genuinely new click (after
// this one has landed) mints its own fresh key.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { RequestAgainButton } from "../RequestAgainButton";
import type { RequestRecord } from "../../api/types";

const mutate = vi.fn();
let mutationState = { mutate, isPending: false, isError: false, error: null as Error | null };

vi.mock("../../hooks/useCreateRequest", () => ({
  useCreateRequest: () => mutationState,
}));

const REQUEST: RequestRecord = {
  request_id: "r-1004",
  requester: "alex.lee@example.org",
  provider: "alicloud",
  account_id: "ali-9001",
  account_name: "alicloud-dev",
  role: "ReadOnly",
  status: "expired",
  justification: "Cost review",
  source: "api",
  created_at: "2026-08-01T07:00:00+00:00",
  approver: "auto-approve",
  resolved_at: "2026-08-01T07:02:00+00:00",
  granted_at: "2026-08-01T07:02:30+00:00",
  expires_at: "2026-08-01T19:02:00+00:00",
  denial_reason: null,
};

function renderButton() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <RequestAgainButton request={REQUEST} />
    </QueryClientProvider>,
  );
}

describe("RequestAgainButton", () => {
  beforeEach(() => {
    mutate.mockReset();
    mutationState = { mutate, isPending: false, isError: false, error: null };
  });

  it("submits the original provider/account/role with a Re-request justification", async () => {
    const user = userEvent.setup();
    renderButton();
    await user.click(screen.getByRole("button", { name: /request again/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    expect(mutate.mock.calls[0][0]).toMatchObject({
      provider: "alicloud",
      accountId: "ali-9001",
      role: "ReadOnly",
      justification: "Re-request: Cost review",
    });
  });

  it("reuses the same key when clicked again before the first attempt succeeds", async () => {
    const user = userEvent.setup();
    renderButton();
    const button = screen.getByRole("button", { name: /request again/i });
    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;
    expect(firstKey).toBeTruthy();

    // The mocked mutation never resolves on its own (it's a plain vi.fn()),
    // so this click is a genuine repeat activation of the SAME attempt — the
    // exact "held Enter / slow re-render" case the key must survive.
    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(2));
    expect(mutate.mock.calls[1][0].idempotencyKey).toBe(firstKey);
  });

  /**
   * THE ENTIRE POINT of round 2's fix, pinned directly. The key survives a
   * failed attempt because the component wires NO `onError` clear-path at
   * all — that correctness rests on the ABSENCE of code, which is exactly
   * the kind of thing a later, reasonable-looking edit (e.g. an `onError:
   * () => { keyRef.current = null }` added "for symmetry" with onSuccess)
   * would silently break: every other shipped test still passes, but a
   * retry after a failed request would once again mint a fresh key and
   * could create a second real request. Without this test, nothing catches
   * that regression.
   */
  it("reuses the same key when retrying after a FAILED attempt", async () => {
    const user = userEvent.setup();
    renderButton();
    const button = screen.getByRole("button", { name: /request again/i });
    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;
    expect(firstKey).toBeTruthy();

    // Drive the FAILURE path explicitly: the real hook's useMutation would
    // invoke `onError`, not `onSuccess`, on a rejected mutationFn. The
    // mocked hook here just holds `mutate`; the component's second argument
    // to `mutate` is where `onSuccess` (and, if one existed, `onError`)
    // lives.
    const options = mutate.mock.calls[0][1] as { onError?: () => void };
    options.onError?.();

    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(2));
    expect(mutate.mock.calls[1][0].idempotencyKey).toBe(firstKey);
  });

  it("mints a fresh key for the next click after the previous attempt succeeded", async () => {
    const user = userEvent.setup();
    renderButton();
    const button = screen.getByRole("button", { name: /request again/i });
    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;

    // Simulate the real hook's per-call onSuccess firing (the mocked hook
    // just holds `mutate`; the component passes onSuccess as its second arg).
    (mutate.mock.calls[0][1].onSuccess as () => void)();

    await user.click(button);
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(2));
    const secondKey = mutate.mock.calls[1][0].idempotencyKey;
    expect(secondKey).toBeTruthy();
    expect(secondKey).not.toBe(firstKey);
  });

  it("is disabled while the mutation is pending", () => {
    mutationState = { mutate, isPending: true, isError: false, error: null };
    renderButton();
    expect(screen.getByRole("button", { name: /request again/i })).toBeDisabled();
  });

  it("renders a structured API error verbatim with its code on failure", () => {
    mutationState = {
      mutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("requester has no Slack account"), {
        code: "policy_violation",
        requestId: "req-9",
      }),
    };
    renderButton();
    expect(screen.getByText(/requester has no Slack account/)).toBeInTheDocument();
    expect(screen.getByText(/policy_violation/)).toBeInTheDocument();
  });
});

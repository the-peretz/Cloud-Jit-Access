// web/src/components/settings/__tests__/AutoApproveToggle.test.tsx
//
// Task 14 — the auto-approve toggle on the admin Settings page.
// `GET /v1/config/auto-approve` -> {auto_approve: bool} (any authenticated
// principal); `PUT /v1/config/auto-approve` {enabled} -> {auto_approve: bool}
// (admin only, routers/config.py). Enabling WEAKENS a control (every new
// request bypasses human review) so it requires a confirmation step;
// disabling restores the safer state and does not.
//
// Uses the REAL useAutoApprove/useSetAutoApprove hooks against a mocked
// ApiClient, same idiom as RevokeConfirmDialog.test.tsx / mutations.test.tsx,
// so isPending/error transitions are genuinely exercised rather than stubbed.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AutoApproveToggle } from "../AutoApproveToggle";
import { ApiTestProvider } from "../../../api/ApiProvider";
import type { ApiClient } from "../../../api/client";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }),
    updateAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }),
    ...overrides,
  } as unknown as ApiClient;
}

function renderToggle({
  api = makeClient(),
  client,
}: {
  api?: ApiClient;
  client?: QueryClient;
} = {}) {
  const queryClient = client ?? new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return {
    queryClient,
    api,
    ...render(
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>
          <AutoApproveToggle />
        </ApiTestProvider>
      </QueryClientProvider>,
    ),
  };
}

describe("AutoApproveToggle", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders the labeled switch and helper text", async () => {
    renderToggle();
    expect(await screen.findByRole("switch", { name: /auto-approve access requests/i })).toBeInTheDocument();
    expect(
      screen.getByText(/when enabled, new requests are approved automatically without human review/i),
    ).toBeInTheDocument();
  });

  it("reflects the current value", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }) });
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());
  });

  it("reflects a false current value", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }) });
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());
  });

  it("enabling asks for confirmation first — no PUT until confirmed", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }) });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());

    await user.click(toggle);

    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(api.updateAutoApprove).not.toHaveBeenCalled();
  });

  it("the switch is disabled while the enable confirmation dialog is open", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }) });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());

    await user.click(toggle);
    await screen.findByRole("dialog");

    expect(toggle).toBeDisabled();
  });

  it("confirming the enable dialog calls PUT with enabled: true", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }) });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());

    await user.click(toggle);
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /confirm/i }));

    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(true));
  });

  it("canceling the enable confirmation leaves the value unchanged and issues no PUT", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }) });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());

    await user.click(toggle);
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /cancel/i }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(api.updateAutoApprove).not.toHaveBeenCalled();
    expect(toggle).not.toBeChecked();
  });

  it("disabling does not ask for confirmation and calls PUT with enabled: false", async () => {
    const api = makeClient({ getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }) });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());

    await user.click(toggle);

    // No dialog interaction at all — the PUT should fire directly.
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(false));
  });

  it("rolls back to the prior value and shows an error message on failure", async () => {
    const api = makeClient({
      getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }),
      updateAutoApprove: vi.fn().mockRejectedValue(
        Object.assign(new Error("The provider is temporarily unavailable"), {
          code: "transient",
          requestId: "req-503",
          status: 503,
        }),
      ),
    });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());

    // Disabling requires no confirmation, so this exercises the rollback path
    // directly against a real failing PUT.
    await user.click(toggle);
    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(false));

    expect(await screen.findByText(/temporarily unavailable/i)).toBeInTheDocument();
    await waitFor(() => expect(toggle).toBeChecked());
  });

  // Review finding: an earlier version cleared the local optimistic override
  // only when the REFETCHED value equaled what this tab just wrote
  // (`query.data.auto_approve === pendingValue`). That silently pins the
  // switch to a WRONG value forever whenever something ELSE changes the
  // server value in between — e.g. a second admin's concurrent PUT. Every
  // other test above mocks `getAutoApprove` to a FIXED value, which is
  // exactly why this branch never got exercised: this test mocks GET to
  // return something DIFFERENT from what the PUT just wrote, simulating a
  // concurrent write winning the race, and asserts the switch ends up
  // showing the REFETCHED server value, not the value this tab optimistically
  // displayed.
  it("shows the refetched server value, not the optimistic one, when a concurrent write changes it", async () => {
    const api = makeClient({
      // Initial load: true.
      getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }),
      updateAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }),
    });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());

    // This tab disables (no confirmation needed) — PUT resolves with
    // {auto_approve: false}, echoing what THIS tab wrote. But the
    // invalidation-triggered refetch (mocked below to return true, as if a
    // concurrent admin re-enabled it a moment later) is what the switch must
    // ultimately trust, not the optimistic `false` this tab displayed.
    const refetchGet = vi.fn().mockResolvedValue({ auto_approve: true });
    api.getAutoApprove = refetchGet;
    await user.click(toggle);
    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(false));

    // The switch must end up reflecting the REFETCHED (concurrent) value,
    // true — not stuck showing the `false` this tab optimistically set and
    // never being corrected because `false !== true` never became `true`.
    await waitFor(() => expect(toggle).toBeChecked());

    // Independently prove a refetch actually ran, rather than the switch
    // merely landing on `true` by some other route — without this, the
    // assertion above would also pass if `onSettled` never invalidated at
    // all and the switch simply never left its optimistic `false` (it would
    // not, in that buggy case, but a future regression that broke the
    // rollback path in a DIFFERENT way could still coincidentally show
    // `true`). Pinning the call directly rules that out.
    expect(refetchGet).toHaveBeenCalled();
  });

  // Review finding: `useSetAutoApprove` originally invalidated only in
  // `onSuccess`. A PUT that writes the value server-side but then fails at
  // the TRANSPORT layer (e.g. a 504 after the write already committed) never
  // reaches `onSuccess` — no invalidation is ever queued, and the switch
  // falls back to the STALE pre-mutation cached value with no refetch to
  // correct it. `onSettled` fixes this by invalidating on BOTH branches, so
  // even a failed mutation still triggers a real refetch. This test mocks
  // the refetch (after the failed PUT) to return a value DIFFERENT from the
  // pre-mutation cache, proving a refetch really was queued on the error
  // path — not merely that the display fell back to a value that happened to
  // look unchanged.
  it("still triggers a refetch after a failed PUT, and shows whatever it returns", async () => {
    const api = makeClient({
      getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }),
      updateAutoApprove: vi.fn().mockRejectedValue(
        Object.assign(new Error("Gateway timeout"), {
          code: "transient",
          requestId: "req-504",
          status: 504,
        }),
      ),
    });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).not.toBeChecked());

    // Enabling requires confirmation; confirm it, then the PUT rejects with a
    // transport-layer error even though (per the scenario) it committed
    // server-side. After that, GET is mocked to return the value the PUT
    // actually wrote (true) — proving the post-error refetch really ran and
    // is what the switch now trusts, not a value inferred locally.
    api.getAutoApprove = vi.fn().mockResolvedValue({ auto_approve: true });
    await user.click(toggle);
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /confirm/i }));

    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(true));
    expect(await screen.findByText(/gateway timeout/i)).toBeInTheDocument();

    // The refetch queued by `onSettled` landed and IS what the switch shows —
    // proof a refetch was actually triggered on the error path, not that the
    // display merely reverted to a value indistinguishable from "unchanged".
    await waitFor(() => expect(toggle).toBeChecked());
  });

  it("switch is disabled while the mutation is in flight", async () => {
    let resolvePut: (v: { auto_approve: boolean }) => void = () => {};
    const api = makeClient({
      getAutoApprove: vi.fn().mockResolvedValue({ auto_approve: true }),
      updateAutoApprove: vi.fn().mockImplementation(
        () => new Promise((resolve) => { resolvePut = resolve; }),
      ),
    });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());

    await user.click(toggle);
    await waitFor(() => expect(toggle).toBeDisabled());

    resolvePut({ auto_approve: false });
    await waitFor(() => expect(toggle).not.toBeDisabled());
  });

  // Review finding (round 2): `useSetAutoApprove`'s `onSettled` must RETURN
  // the `invalidateQueries` promise, not discard it in a brace body that
  // implicitly returns `undefined`. TanStack `await`s whatever `onSettled`
  // returns before flipping `mutation.isPending` back to `false` — a
  // discarded promise makes `isPending` go `false` the instant the PUT
  // itself settles, well BEFORE the invalidation-triggered refetch actually
  // lands. Since the switch's `disabled` is keyed on `mutation.isPending`
  // (not `query.isFetching`, which stays blind to a background refetch of an
  // already-populated query) and the clearing effect is keyed on the SAME
  // `isPending`, a discarded promise creates a real window where the switch
  // is both re-enabled AND showing the STALE pre-mutation `serverValue` —
  // clickable and wrong at the same time. This test delays the refetch GET
  // well past the PUT's own resolution and asserts the switch stays
  // DISABLED for the whole gap, only re-enabling once the delayed refetch
  // has actually landed with the fresh value.
  it("stays disabled through the whole refetch window, not just until the PUT itself resolves", async () => {
    let resolveRefetch: (v: { auto_approve: boolean }) => void = () => {};
    let refetchCallCount = 0;
    const api = makeClient({
      getAutoApprove: vi.fn().mockImplementation(() => {
        refetchCallCount += 1;
        // The FIRST call is the initial load — resolve it immediately so the
        // switch has a starting value. Every call AFTER that is the
        // invalidation-triggered refetch, deliberately held open.
        if (refetchCallCount === 1) return Promise.resolve({ auto_approve: true });
        return new Promise((resolve) => { resolveRefetch = resolve; });
      }),
      // The PUT itself resolves fast — the whole point is that a fast PUT
      // must NOT re-enable the switch while the slower refetch it triggered
      // is still outstanding.
      updateAutoApprove: vi.fn().mockResolvedValue({ auto_approve: false }),
    });
    const user = userEvent.setup();
    renderToggle({ api });
    const toggle = await screen.findByRole("switch", { name: /auto-approve access requests/i });
    await waitFor(() => expect(toggle).toBeChecked());

    await user.click(toggle);
    await waitFor(() => expect(api.updateAutoApprove).toHaveBeenCalledWith(false));

    // The PUT has resolved by now, but the refetch it triggered is STILL
    // pending (never resolved yet) — the switch must remain disabled for
    // this entire window. A discarded `onSettled` promise would have already
    // re-enabled it here, showing the stale `true` while clickable.
    await waitFor(() => expect(toggle).toBeDisabled());
    expect(toggle).toBeDisabled();

    resolveRefetch({ auto_approve: false });
    await waitFor(() => expect(toggle).not.toBeDisabled());
    expect(toggle).not.toBeChecked();
  });
});

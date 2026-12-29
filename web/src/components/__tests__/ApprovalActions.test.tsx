// web/src/components/__tests__/ApprovalActions.test.tsx
//
// Task 10 — inline Approve/Deny on the Requests table. Admin-gated (UI-side;
// the API is the real authority). Approve mutates directly; Deny opens
// DenyReasonDialog rather than mutating on click (a reason is required and
// must never default to blank).
//
// Uses the REAL hooks (useApproveRequest/useDenyRequest/useMe) against a
// mocked ApiClient — same idiom as hooks/__tests__/mutations.test.tsx — rather
// than mocking the hooks themselves. A hand-rolled hook mock cannot reproduce
// the isPending -> isError/isSuccess state transitions a real `useMutation`
// settles into after `mutate()` resolves or rejects; going through the real
// hooks makes those transitions (and the conflict-handling `onError` path)
// genuinely exercised rather than simulated.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApprovalActions } from "../ApprovalActions";
import { ApiError } from "../../api/ApiError";
import { meWithPermissions } from "../../mocks/data";
import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";
import type { Me, RequestRecord } from "../../api/types";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getMe: vi.fn().mockResolvedValue({ email: "admin@example.org", actor_type: "user", is_admin: true } as Me),
    approveRequest: vi.fn().mockResolvedValue({ request_id: "r-2001", status: "approved" }),
    denyRequest: vi.fn().mockResolvedValue({ request_id: "r-2001", status: "denied" }),
    ...overrides,
  } as unknown as ApiClient;
}

const PENDING_REQUEST: RequestRecord = {
  request_id: "r-2001",
  requester: "alice@example.org",
  provider: "aws",
  account_id: "111122223333",
  account_name: "aws-dev",
  role: "ReadOnly",
  status: "pending",
  justification: "Investigate an alert",
  source: "slack",
  created_at: "2026-08-10T09:00:00+00:00",
  approver: null,
  resolved_at: null,
  granted_at: null,
  expires_at: null,
  denial_reason: null,
};

const DENIED_REQUEST: RequestRecord = { ...PENDING_REQUEST, request_id: "r-2002", status: "denied" };

function renderActions(
  request: RequestRecord = PENDING_REQUEST,
  { api = makeClient(), client }: { api?: ApiClient; client?: QueryClient } = {},
) {
  const queryClient = client ?? new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return {
    queryClient,
    api,
    ...render(
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>
          <ApprovalActions request={request} />
        </ApiTestProvider>
      </QueryClientProvider>,
    ),
  };
}

describe("ApprovalActions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders nothing for a non-admin", async () => {
    const api = makeClient({
      getMe: vi.fn().mockResolvedValue({ email: "u@example.org", actor_type: "user", is_admin: false }),
    });
    renderActions(PENDING_REQUEST, { api });
    await waitFor(() => expect(api.getMe).toHaveBeenCalled());
    expect(screen.queryByRole("button", { name: /approve/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /deny/i })).not.toBeInTheDocument();
  });

  it("renders nothing while identity is still loading", () => {
    const api = makeClient({ getMe: vi.fn().mockReturnValue(new Promise(() => {})) });
    renderActions(PENDING_REQUEST, { api });
    expect(screen.queryByRole("button", { name: /approve/i })).not.toBeInTheDocument();
  });

  /**
   * Affordance-gating decision (see report): admin controls are NOT gated on
   * request status client-side — that would duplicate the backend's
   * ConditionExpression-derived transition policy as a second source of
   * truth. An admin can see Approve on an already-denied row; clicking it is
   * a legitimate 409 invalid_state, handled below, not a client-side ban.
   */
  it("renders Approve and Deny for an admin regardless of the row's status", async () => {
    renderActions(DENIED_REQUEST);
    expect(await screen.findByRole("button", { name: "Approve request r-2002" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Deny request r-2002" })).toBeInTheDocument();
  });

  it("gives each row's buttons an accessible name naming the request", async () => {
    renderActions();
    expect(await screen.findByRole("button", { name: "Approve request r-2001" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Deny request r-2001" })).toBeInTheDocument();
  });

  it("Approve calls the API with the request id", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api });
    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));
    await waitFor(() => expect(api.approveRequest).toHaveBeenCalledWith("r-2001"));
  });

  it("Deny opens the reason dialog rather than mutating directly", async () => {
    const api = makeClient();
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api });
    await user.click(await screen.findByRole("button", { name: "Deny request r-2001" }));
    expect(api.denyRequest).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("disables Approve while its mutation is pending", async () => {
    let resolveApprove: (v: { request_id: string; status: string }) => void = () => {};
    const api = makeClient({
      approveRequest: vi.fn().mockImplementation(
        () => new Promise((resolve) => { resolveApprove = resolve; }),
      ),
    });
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api });
    const button = await screen.findByRole("button", { name: "Approve request r-2001" });
    await user.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    resolveApprove({ request_id: "r-2001", status: "approved" });
  });

  it("renders a 409 conflict error verbatim with its code, associated with the Approve control", async () => {
    const api = makeClient({
      approveRequest: vi.fn().mockRejectedValue(
        Object.assign(new Error("Request is no longer pending"), {
          code: "invalid_state",
          requestId: "req-conflict-1",
          status: 409,
        }),
      ),
    });
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api });
    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));
    expect(await screen.findByText(/Request is no longer pending/)).toBeInTheDocument();
    expect(screen.getByText(/invalid_state/)).toBeInTheDocument();
    const approveButton = screen.getByRole("button", { name: "Approve request r-2001" });
    const describedBy = approveButton.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy!)).toHaveTextContent(/Request is no longer pending/);
  });

  it("refetches requests and grants on a 409 so the row corrects itself", async () => {
    const api = makeClient({
      approveRequest: vi.fn().mockRejectedValue(
        Object.assign(new Error("Request is no longer pending"), {
          code: "invalid_state",
          requestId: "req-conflict-2",
          status: 409,
        }),
      ),
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api, client });
    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
      expect(keys).toContain("grants");
    });
  });

  it("on a 404 not_found, shows the message and refetches so the row reconciles", async () => {
    const api = makeClient({
      approveRequest: vi.fn().mockRejectedValue(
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
    renderActions(PENDING_REQUEST, { api, client });
    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));
    expect(await screen.findByText(/Request not found/)).toBeInTheDocument();
    await waitFor(() => {
      const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
      expect(keys).toContain("requests");
    });
  });

  it("on a 503 transient error, says it's retryable and does NOT invalidate requests/grants", async () => {
    const api = makeClient({
      approveRequest: vi.fn().mockRejectedValue(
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
    renderActions(PENDING_REQUEST, { api, client });
    const button = await screen.findByRole("button", { name: "Approve request r-2001" });
    await user.click(button);
    expect(await screen.findByText(/temporarily unavailable/)).toBeInTheDocument();
    // The brief requires 503 to say it's retryable, not just render the raw
    // message — this is the `actionErrorHint` prefix, same idiom as
    // NewRequestDialog's SubmitError.
    expect(screen.getByText(/retry/i)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).not.toContain("requests");
    expect(keys).not.toContain("grants");
    // Still enabled — the user can just click again.
    await waitFor(() => expect(button).not.toBeDisabled());
  });

  it("on a 403 not_authorized, surfaces it honestly and invalidates identity", async () => {
    const api = makeClient({
      approveRequest: vi.fn().mockRejectedValue(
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
    renderActions(PENDING_REQUEST, { api, client });
    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));
    expect(await screen.findByText(/Administrator privileges are required/)).toBeInTheDocument();
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("me");
    expect(keys).not.toContain("requests");
  });
});

describe("ApprovalActions after an uncertain approve (F6)", () => {
  it("leaves the pending state, shows the uncertain outcome, refetches requests, and does not replay", async () => {
    const timeout = Object.assign(
      new Error("Request to /v1/requests/r-2001/approve timed out after 30000 ms."),
      { code: "request_timeout", status: 0, requestId: null },
    );
    const api = makeClient({ approveRequest: vi.fn().mockRejectedValue(timeout) });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    renderActions(PENDING_REQUEST, { api, client });

    await user.click(await screen.findByRole("button", { name: "Approve request r-2001" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/not confirm/i);
    const button = screen.getByRole("button", { name: "Approve request r-2001" });
    expect(button).toBeEnabled();
    expect(button).toHaveTextContent("Approve");
    expect(api.approveRequest).toHaveBeenCalledTimes(1);
    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
  });
});

describe("ApprovalActions for a console role holder", () => {
  const as = (me: Me, overrides: Partial<ApiClient> = {}) =>
    makeClient({ getMe: vi.fn().mockResolvedValue(me), ...overrides });
  const editor = meWithPermissions({ requests: "edit" });

  /** Waits until `/v1/me` has answered, so an absence assertion means something. */
  async function settled(api: ApiClient) {
    await waitFor(() => expect(api.getMe).toHaveBeenCalled());
    await act(async () => {});
  }

  it("renders no action button at Read", async () => {
    const api = as(meWithPermissions({ requests: "read" }));
    renderActions(PENDING_REQUEST, { api });
    await settled(api);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("offers Approve and Deny on someone else's request at Edit", async () => {
    renderActions(PENDING_REQUEST, { api: as(editor) });
    expect(await screen.findByRole("button", { name: /approve request/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /deny request/i })).toBeInTheDocument();
  });

  it("offers only Deny on the holder's own request, whatever the case of the address", async () => {
    const own = { ...PENDING_REQUEST, requester: ` ${editor.email.toUpperCase()} ` };
    renderActions(own, { api: as(editor) });
    expect(await screen.findByRole("button", { name: /deny request/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve request/i })).not.toBeInTheDocument();
  });

  it("still offers a full admin Approve on their own request", async () => {
    const own = { ...PENDING_REQUEST, requester: "admin@example.com" };
    renderActions(own);
    expect(await screen.findByRole("button", { name: /approve request/i })).toBeInTheDocument();
  });

  it("shows the server's self_approval message plainly", async () => {
    const error = new ApiError({
      status: 403,
      code: "self_approval",
      message: "You cannot approve your own request.",
      requestId: "req-9",
    });
    const api = as(editor, { approveRequest: vi.fn().mockRejectedValue(error) });
    renderActions(PENDING_REQUEST, { api });
    await userEvent.click(await screen.findByRole("button", { name: /approve request/i }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("You cannot approve your own request.");
  });
});

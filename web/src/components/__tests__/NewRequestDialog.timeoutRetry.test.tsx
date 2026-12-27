// web/src/components/__tests__/NewRequestDialog.timeoutRetry.test.tsx
//
// F6: a create that times out is an uncertain outcome. The dialog must refetch
// the lists it would appear in, and a retry must reuse the submission's
// idempotency key, so the server replays rather than creating a second row.
//
// Unlike the other dialog suites, `useCreateRequest` is REAL and so is the
// ApiClient beneath it. The fetch double honours the signal like the platform,
// and the fake clock stands in for the 30 s deadline. The assertion reads the
// `Idempotency-Key` header off the wire, not a mock's argument list.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../../api/ApiProvider";
import { ApiClient } from "../../api/client";
import { NewRequestDialog } from "../NewRequestDialog";

vi.mock("../../hooks/useAccounts", () => ({
  useAccounts: () => ({
    data: [{ account_id: "111111111111", account_name: "account-a", provider: "aws", label: "account-a (111111111111)" }],
    isLoading: false,
    isError: false,
  }),
}));
vi.mock("../../hooks/useRoles", () => ({
  useRoles: () => ({ data: [{ name: "ReadOnly", provider: "aws", time_limited: false, duration_hours: null }], isLoading: false }),
}));
vi.mock("../../hooks/useProviders", () => ({
  useProviders: () => ({
    data: { items: [{ id: "aws", display_name: "Amazon Web Services", family: "aws" }] },
    isLoading: false,
    isError: false,
  }),
}));

const IDENTITY = { email: "u@example.org", actor_type: "user", is_admin: false };
const CREATED = { request_id: "r-9", status: "pending" };

/**
 * The first POST never settles until its signal aborts. The second POST
 * completes. Both are recorded with their headers, so the test can read the
 * idempotency key the dialog actually sent.
 */
function fetchDouble() {
  const posts: Headers[] = [];
  let attempt = 0;
  const fetchImpl = vi.fn((url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    if (method === "GET" && url.endsWith("/v1/me")) {
      return Promise.resolve(new Response(JSON.stringify(IDENTITY), { status: 200, headers: { "content-type": "application/json" } }));
    }
    if (method === "POST" && url.endsWith("/v1/requests")) {
      posts.push(new Headers(init.headers));
      const attemptNumber = attempt++;
      return new Promise<Response>((resolve, reject) => {
        if (attemptNumber === 0) {
          init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
          return;
        }
        resolve(new Response(JSON.stringify(CREATED), { status: 201, headers: { "content-type": "application/json" } }));
      });
    }
    return Promise.reject(new Error(`unexpected ${method} ${url}`));
  });
  return { fetchImpl, posts };
}

/** The boundary's own 504 arrives as a real response, not a client-side abort. */
function gatewayTimeoutFetchDouble() {
  const posts: Headers[] = [];
  const fetchImpl = vi.fn((url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    if (method === "GET" && url.endsWith("/v1/me")) {
      return Promise.resolve(new Response(JSON.stringify(IDENTITY), { status: 200, headers: { "content-type": "application/json" } }));
    }
    if (method === "POST" && url.endsWith("/v1/requests")) {
      posts.push(new Headers(init.headers));
      const body = { code: "gateway_timeout", message: "The request took too long to complete", request_id: "req-504" };
      return Promise.resolve(new Response(JSON.stringify(body), { status: 504, headers: { "content-type": "application/json" } }));
    }
    return Promise.reject(new Error(`unexpected ${method} ${url}`));
  });
  return { fetchImpl, posts };
}

describe("NewRequestDialog after a boundary 504 gateway_timeout", () => {
  it("shows the uncertain-outcome copy, refetches the lists, and does not replay on its own", async () => {
    const { fetchImpl, posts } = gatewayTimeoutFetchDouble();
    const api = new ApiClient({
      baseUrl: "https://api.test",
      getAccessToken: () => "tok-1",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(queryClient, "invalidateQueries");

    render(
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>
          <NewRequestDialog open onOpenChange={vi.fn()} />
        </ApiTestProvider>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    await user.type(screen.getByLabelText(/justification/i), "need it");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    await vi.waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/did not confirm/i));
    expect(screen.getByRole("alert")).toHaveTextContent(/gateway_timeout/);

    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
    expect(posts).toHaveLength(1);
  });
});

describe("NewRequestDialog after a timed-out create (F6)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("refetches the lists, and a retry sends the same Idempotency-Key the timed-out attempt sent", async () => {
    const { fetchImpl, posts } = fetchDouble();
    const api = new ApiClient({
      baseUrl: "https://api.test",
      getAccessToken: () => "tok-1",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(queryClient, "invalidateQueries");
    const onOpenChange = vi.fn();

    render(
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>
          <NewRequestDialog open onOpenChange={onOpenChange} />
        </ApiTestProvider>
      </QueryClientProvider>,
    );

    // Fill the form on real timers, then put only the deadline's timers on the fake clock.
    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    await user.type(screen.getByLabelText(/justification/i), "need it");

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    fireEvent.click(screen.getByRole("button", { name: /submit request/i }));

    await vi.advanceTimersByTimeAsync(30_000);
    await vi.waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/did not confirm/i));

    const keys = invalidate.mock.calls.map((c) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
    expect(posts).toHaveLength(1);

    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    await vi.waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));

    expect(posts).toHaveLength(2);
    expect(posts[1].get("idempotency-key")).toBeTruthy();
    expect(posts[1].get("idempotency-key")).toBe(posts[0].get("idempotency-key"));
  });
});

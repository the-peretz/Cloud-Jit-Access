// The "Requester" / "User" free-text filter is for admins and `requests` viewers.
//
// `requester=` is honored only for them: the API forces a non-admin's scope
// to their own address and DISCARDS the param (routers/requests.py
// `list_requests`, routers/grants.py `list_grants`). Offering the field to a
// non-admin is therefore a control that silently does nothing -- type a
// colleague's address and your OWN rows come back, which reads as a broken
// filter rather than as an enforced boundary.
//
// This is UX only. The API is, as everywhere else in this console, the real
// authority -- these tests pin the affordance, not the security property.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ExplorerPage } from "../ExplorerPage";
import { RequestsPage } from "../RequestsPage";
import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";
import type { Me } from "../../api/types";

const EMPTY_PAGE = { items: [], next_token: null };

function makeApi(isAdmin: boolean, overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getMe: vi.fn().mockResolvedValue({
      email: "user@example.org",
      actor_type: "user",
      is_admin: isAdmin,
    } as Me),
    listRequests: vi.fn().mockResolvedValue(EMPTY_PAGE),
    listGrants: vi.fn().mockResolvedValue(EMPTY_PAGE),
    listAccounts: vi.fn().mockResolvedValue(EMPTY_PAGE),
    listRoles: vi.fn().mockResolvedValue({ items: [] }),
    ...overrides,
  } as unknown as ApiClient;
}

function renderPage(node: React.ReactNode, api: ApiClient) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <ApiTestProvider client={api}>
        <MemoryRouter>{node}</MemoryRouter>
      </ApiTestProvider>
    </QueryClientProvider>,
  );
}

describe.each([
  { name: "RequestsPage", node: <RequestsPage />, label: /^requester$/i },
  { name: "ExplorerPage", node: <ExplorerPage />, label: /^user$/i },
])("$name requester filter", ({ node, label }) => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("offers the filter to an admin", async () => {
    const api = makeApi(true);
    renderPage(node, api);
    expect(await screen.findByLabelText(label)).toBeInTheDocument();
  });

  it("hides the filter from a non-admin", async () => {
    const api = makeApi(false);
    renderPage(node, api);
    await waitFor(() => expect(api.getMe).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByLabelText(label)).not.toBeInTheDocument());
  });

  it("hides the filter while identity is still loading", () => {
    // Fail CLOSED: an unresolved `useMe()` must not flash an admin control.
    const api = makeApi(false, { getMe: vi.fn().mockReturnValue(new Promise(() => {})) });
    renderPage(node, api);
    expect(screen.queryByLabelText(label)).not.toBeInTheDocument();
  });
});

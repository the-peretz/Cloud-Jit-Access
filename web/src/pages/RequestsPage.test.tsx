import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { renderApp } from "../test/render";
import { CONTROL_SELECTOR, controlName, expectOnlyReadOnlyControls } from "../test/readOnly";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER, REQUESTS, meWithPermissions } from "../mocks/data";
import { RequestsPage } from "./RequestsPage";

// MSW is not started globally (src/test/setup.ts is jest-dom + cleanup only),
// so every page test stands up its own server — see task-6-report concern 1.
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.events.removeAllListeners();
  server.resetHandlers();
  // `identity` is MODULE state in handlers.ts, not a handler override, so
  // resetHandlers() does NOT restore it. Leaving it admin would silently give
  // every later test an admin view.
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

/**
 * The mock sorts by `created_at` DESC with PAGE_SIZE 2, so the fixture rows
 * split as:
 *   page 1 → r-1005 (grant_pending, "Latency investigation")
 *            r-1002 (granted,       "Hotfix deploy")
 *   page 2 → r-1001 (pending,       "Investigating alert 44")
 *            r-1003 (denied,        account_name: NULL)
 *   page 3 → r-1004 (expired)
 * Assertions below are written against that split rather than against fixture
 * declaration order.
 */

/** Install a handler capturing every query string the page issues. */
function captureUrls(
  response: { items: unknown[]; next_token: string | null } = { items: [], next_token: null },
) {
  const urls: string[] = [];
  server.use(
    http.get(`${API_BASE}/v1/requests`, ({ request }) => {
      urls.push(new URL(request.url).search);
      return HttpResponse.json(response);
    }),
  );
  return urls;
}

describe("RequestsPage", () => {
  it("mounts the My GitHub requests list when the web lane is on", async () => {
    server.use(
      http.get(`${API_BASE}/v1/github/identity`, () =>
        HttpResponse.json({ web_requests_enabled: true, organizations: [] }),
      ),
      http.get(`${API_BASE}/v1/github/requests`, () =>
        HttpResponse.json({
          requests: [
            {
              request_id: "req-1", organization_id: "o1", organization_login: "example-org",
              repository_id: "r1", repository_name: "repo-a", role: "write", status: "granted",
              status_reason: null, source: "web", requested_at: "2026-12-20T10:00:00Z",
              requested_duration_hours: 4, approved_duration_hours: 4, expires_at: null,
            },
          ],
          count: 1,
          truncated: false,
        }),
      ),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    expect(await screen.findByRole("heading", { name: "My GitHub requests" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "example-org/repo-a" })).toBeInTheDocument();
  });

  it("keeps the legacy provider filter order before and after the enabled catalog resolves", async () => {
    let release!: () => void;
    const delayed = new Promise<void>((resolve) => { release = resolve; });
    server.use(http.get(`${API_BASE}/v1/providers`, async () => {
      await delayed;
      return HttpResponse.json({ items: [
        { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
        { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
        { id: "aws", display_name: "AWS", family: "aws" },
      ] });
    }));
    const { queryClient } = renderApp(<RequestsPage />, { route: "/requests" });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    const labels = () => Array.from(select.options).map((option) => option.textContent);
    expect(labels()).toEqual(["All", "AWS", "Tencent", "Alibaba Cloud"]);
    release();
    await waitFor(() => expect(queryClient.getQueryData(["providers", undefined])).toBeDefined());
    expect(labels()).toEqual(["All", "AWS", "Tencent", "Alibaba Cloud"]);
  });

  it.each(["loading", "failure"] as const)("keeps request provider choices during catalog %s", async (state) => {
    if (state === "loading") {
      server.use(http.get(`${API_BASE}/v1/providers`, async () => {
        await new Promise(() => {});
        return HttpResponse.json({ items: [] });
      }));
    } else {
      server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ error: "unavailable" }, { status: 500 })));
    }
    renderApp(<RequestsPage />, { route: "/requests" });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    expect(within(select).getByRole("option", { name: "AWS" })).toBeInTheDocument();
    expect(within(select).getByRole("option", { name: "Tencent" })).toBeInTheDocument();
    expect(within(select).getByRole("option", { name: "Alibaba Cloud" })).toBeInTheDocument();
  });

  it("drops a provider deep link outside the non-admin enabled allowlist from selection and request", async () => {
    const urls = captureUrls();
    server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws", display_name: "AWS", family: "aws" },
    ] })));
    renderApp(<RequestsPage />, { route: "/requests?provider=aws-gov" });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    await waitFor(() => expect(urls.length).toBeGreaterThan(0));
    expect(select.value).toBe("");
    expect(urls.every((url) => !new URLSearchParams(url).has("provider"))).toBe(true);
  });

  it("applies an enabled GovCloud deep link from the resolved catalog to selection and request", async () => {
    const urls = captureUrls();
    server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws", display_name: "AWS", family: "aws" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
    ] })));
    renderApp(<RequestsPage />, { route: "/requests?provider=aws-gov" });
    await waitFor(() => expect(urls.some((url) => new URLSearchParams(url).get("provider") === "aws-gov")).toBe(true));
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("aws-gov");
  });

  it("holds a GovCloud deep link until the enabled catalog resolves", async () => {
    const urls = captureUrls();
    let release!: () => void;
    const delayed = new Promise<void>((resolve) => { release = resolve; });
    server.use(http.get(`${API_BASE}/v1/providers`, async () => {
      await delayed;
      return HttpResponse.json({ items: [
        { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
        { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
        { id: "aws", display_name: "AWS", family: "aws" },
        { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      ] });
    }));
    renderApp(<RequestsPage />, { route: "/requests?provider=aws-gov" });
    expect(await screen.findByLabelText("Provider")).toBeInTheDocument();
    expect(urls).toEqual([]);
    release();
    await waitFor(() => expect(urls).toContain("?provider=aws-gov"));
    expect(urls).toEqual(["?provider=aws-gov"]);
  });

  it("renders a semantic table of requests with column headers", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    const table = await screen.findByRole("table", { name: /access requests/i });
    for (const header of ["Status", "Provider", "Requester", "Account", "Role", "Created"]) {
      expect(
        within(table).getByRole("columnheader", { name: new RegExp(header, "i") }),
      ).toBeInTheDocument();
    }
  });

  it("uses a real table element, never a div grid", async () => {
    const { container } = renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("table", { name: /access requests/i });
    expect(container.querySelector("table")).not.toBeNull();
    expect(container.querySelector('[role="grid"]')).toBeNull();
    // Every header cell is a real th[scope=col].
    for (const th of container.querySelectorAll("thead th")) {
      expect(th.getAttribute("scope")).toBe("col");
    }
  });

  it("renders the first page of rows from the API", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    // "Latency investigation" is r-1005's justification and is unique; the
    // account name demo-prod appears on BOTH page-1 rows.
    expect(await screen.findByRole("link", { name: /r-1005/ })).toBeInTheDocument();
    expect(screen.getAllByText("demo-prod").length).toBe(2);
    expect(screen.getByText("AdministratorAccess")).toBeInTheDocument();
  });

  it("shows a status chip per row", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    // Scoped to the table: "Grant pending" is also a filter <option> label.
    const table = within(screen.getByRole("table", { name: /access requests/i }));
    // Humanised, not raw snake_case.
    expect(table.getByText("Grant pending")).toBeInTheDocument();
    expect(table.getByText("Granted")).toBeInTheDocument();
    expect(screen.queryByText("grant_pending")).not.toBeInTheDocument();
  });

  it("renders created timestamps in the viewer's locale, not raw ISO", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    expect(screen.queryByText("2026-08-07T11:00:00+00:00")).not.toBeInTheDocument();
    // r-1002's created_at, formatted through lib/time under the pinned TZ=UTC.
    expect(screen.getByText(/Aug 07, 2026/)).toBeInTheDocument();
  });

  it("seeds filter controls from the URL", async () => {
    renderApp(<RequestsPage />, { route: "/requests?status=granted&provider=aws" });
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLSelectElement>("Status").value).toBe("granted"),
    );
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("aws");
  });

  it("offers all eleven statuses in the filter dropdown", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    const select = await screen.findByLabelText<HTMLSelectElement>("Status");
    // Eleven statuses plus the "All" placeholder.
    expect(within(select).getAllByRole("option")).toHaveLength(12);
    expect(within(select).getByRole("option", { name: "Grant pending" })).toBeInTheDocument();
  });

  it("sends the chosen status as a query param and re-queries", async () => {
    const urls = captureUrls();
    renderApp(<RequestsPage />, { route: "/requests" });
    await waitFor(() => expect(urls.length).toBe(1));
    await userEvent.selectOptions(screen.getByLabelText("Status"), "denied");
    await waitFor(() => expect(urls.some((u) => u.includes("status=denied"))).toBe(true));
  });

  it("sends date filters as bare day strings, unshifted", async () => {
    const urls = captureUrls();
    renderApp(<RequestsPage />, {
      route: "/requests?from_date=2026-08-01&to_date=2026-08-07",
    });
    await waitFor(() => expect(urls.length).toBe(1));
    // to_date is INCLUSIVE server-side, so the chosen day passes verbatim —
    // no half-open +1-day expansion.
    expect(urls[0]).toContain("from_date=2026-08-01");
    expect(urls[0]).toContain("to_date=2026-08-07");
    expect(urls[0]).not.toContain("2026-08-08");
  });

  it("debounces the free-text requester filter into a single request", async () => {
    // The Requester/User filter is for admins and `requests` viewers:
    // `requester=` is discarded for everyone else, so the field is not
    // rendered for them (pages/__tests__/requesterFilter.test.tsx).
    // This test is about the filter's BEHAVIOUR, so it runs as an admin.
    setMockIdentity(ME_ADMIN);
    const urls = captureUrls();
    renderApp(<RequestsPage />, { route: "/requests" });
    await waitFor(() => expect(urls.length).toBe(1));
    await userEvent.type(screen.getByLabelText("Requester"), "alex");
    await waitFor(() => expect(urls.some((u) => u.includes("requester=alex"))).toBe(true), {
      timeout: 2000,
    });
    expect(urls.filter((u) => u.includes("requester=")).length).toBe(1);
  });

  it("clears all filters back to an unfiltered query", async () => {
    renderApp(<RequestsPage />, { route: "/requests?status=denied&provider=tencent" });
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLSelectElement>("Status").value).toBe("denied"),
    );
    await userEvent.click(screen.getByRole("button", { name: /clear filters/i }));
    expect(screen.getByLabelText<HTMLSelectElement>("Status").value).toBe("");
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("");
  });

  it("expands a row to reveal permission, timing, and target detail", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    const toggles = screen.getAllByRole("button", { name: /show details/i });
    expect(toggles[0]).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggles[0]);
    expect(toggles[0]).toHaveAttribute("aria-expanded", "true");

    // aria-controls must point at an element that actually exists once open.
    const controls = toggles[0].getAttribute("aria-controls");
    expect(controls).toBeTruthy();
    const panel = document.getElementById(controls as string);
    expect(panel).not.toBeNull();

    const detail = within(panel as HTMLElement);
    expect(detail.getByText(/Permission/i)).toBeInTheDocument();
    expect(detail.getByText(/Timing/i)).toBeInTheDocument();
    expect(detail.getByText(/Target/i)).toBeInTheDocument();
    expect(detail.getByText(/Source/i)).toBeInTheDocument();
    expect(detail.getByText(/Approver/i)).toBeInTheDocument();
    // toggles[0] is r-1005 — the newest row.
    expect(detail.getByText("Latency investigation")).toBeInTheDocument();
  });

  // `principal` is NOT on the API surface: schemas.py deliberately excludes
  // provider_principal_id. A "Principal" row here would render undefined.
  it("renders no Principal detail, which the API does not expose", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    await userEvent.click(screen.getAllByRole("button", { name: /show details/i })[0]);
    expect(screen.queryByText(/Principal/i)).not.toBeInTheDocument();
  });

  it("labels a failed request’s reason 'Why it failed'", async () => {
    const record = {
      ...REQUESTS[0],
      status: "failed",
      denial_reason: "You have no account in Dev.",
    };
    captureUrls({ items: [record], next_token: null });
    renderApp(<RequestsPage />, { route: "/requests" });
    await userEvent.click(await screen.findByRole("button", { name: /show details/i }));
    expect(await screen.findByText(record.denial_reason)).toBeInTheDocument();
    expect(screen.getByText("Why it failed")).toBeInTheDocument();
    expect(screen.queryByText("Denial reason")).not.toBeInTheDocument();
  });

  it("shows a denial reason only on a row that has one", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });

    // r-1005 has denial_reason: null → no entry at all.
    await userEvent.click(screen.getAllByRole("button", { name: /show details/i })[0]);
    expect(screen.queryByText(/Denial reason/i)).not.toBeInTheDocument();

    // r-1003 (page 2) carries one.
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));
    await screen.findByRole("link", { name: /r-1003/ });
    const toggles = screen.getAllByRole("button", { name: /show details/i });
    await userEvent.click(toggles[toggles.length - 1]);
    expect(await screen.findByText(/Denial reason/i)).toBeInTheDocument();
    expect(screen.getByText("Use the staging account for test traffic")).toBeInTheDocument();
  });

  it("collapses an expanded row again", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    const toggle = screen.getAllByRole("button", { name: /show details/i })[0];
    await userEvent.click(toggle);
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });

  it("links each row to its detail view", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    expect(await screen.findByRole("link", { name: /r-1005/ })).toHaveAttribute(
      "href",
      "/requests/r-1005",
    );
  });

  it("loads the next page and appends rows, forwarding the opaque token", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    expect(screen.queryByRole("link", { name: /r-1001/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));
    expect(await screen.findByRole("link", { name: /r-1001/ })).toBeInTheDocument();
    // First page rows remain — pages append, they do not replace.
    expect(screen.getByRole("link", { name: /r-1005/ })).toBeInTheDocument();
  });

  // account_name is nullable; r-1003 (page 2) is the null row.
  it("renders a null account_name as a dash, never the string 'null'", async () => {
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-1005/ });
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));
    const row = (await screen.findByRole("link", { name: /r-1003/ })).closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).queryByText("null")).not.toBeInTheDocument();
    expect(within(row as HTMLElement).getByText("200000000001")).toBeInTheDocument();
  });

  it("hides Load more once next_token is null", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => HttpResponse.json({ items: [], next_token: null })),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument(),
    );
  });

  /**
   * THE highest-risk behaviour in this project (reconciliation §7).
   *
   * The API applies authorization filtering AFTER reading each DynamoDB page,
   * so `{items: [], next_token: "t"}` means "nothing for you on THIS page, but
   * more pages follow" — not "end of results". Deriving "has more" from
   * `items.length` strands the user on an empty screen while their rows sit on
   * page 2.
   */
  it("still renders Load more for an empty page carrying a live next_token", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests`, () =>
        HttpResponse.json({ items: [], next_token: "page-2" }),
      ),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    expect(await screen.findByRole("button", { name: /load more/i })).toBeInTheDocument();
  });

  it("does not claim iteration is complete while an empty page carries a token", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests`, () =>
        HttpResponse.json({ items: [], next_token: "page-2" }),
      ),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("button", { name: /load more/i });
    // Asserted on testids, NOT on copy: the two empty states differ only in
    // wording, so a regex like /no requests match/i would stop discriminating
    // the moment someone reworded "No matching requests" to "No requests
    // matched". The testid survives any copy edit.
    expect(screen.queryByTestId("empty-terminal")).not.toBeInTheDocument();
    expect(screen.getByTestId("empty-more-pages")).toBeInTheDocument();
  });

  it("finds rows by paging past an empty page with a live token", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        call += 1;
        // Page 1 is empty but not terminal; the real row is on page 2.
        if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        return HttpResponse.json({
          items: [
            {
              request_id: "r-late",
              requester: "alex.lee@example.org",
              provider: "aws",
              account_id: "123456789012",
              account_name: "demo-prod",
              role: "ReadOnlyAccess",
              status: "pending",
              justification: "Late arrival",
              source: "slack",
              created_at: "2026-08-07T09:15:00+00:00",
              approver: null,
              resolved_at: null,
              granted_at: null,
              expires_at: null,
              denial_reason: null,
            },
          ],
          next_token: null,
        });
      }),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
    expect(await screen.findByRole("link", { name: /r-late/ })).toBeInTheDocument();
  });

  it("shows an empty state when no requests match", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => HttpResponse.json({ items: [], next_token: null })),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    // The terminal state specifically — and NOT the "more pages" one.
    expect(await screen.findByTestId("empty-terminal")).toBeInTheDocument();
    expect(screen.queryByTestId("empty-more-pages")).not.toBeInTheDocument();
    expect(screen.getByText(/no requests match/i)).toBeInTheDocument();
  });

  // A next_token is bound to the filters that minted it (§7b): replaying one
  // after a filter change is 400 invalid_next_token. Keying the query on the
  // filters means a filter edit starts a fresh, tokenless query.
  it("restarts pagination from a clean token when a filter changes", async () => {
    const urls = captureUrls({ items: [], next_token: "tok-1" });
    renderApp(<RequestsPage />, { route: "/requests" });
    await waitFor(() => expect(urls.length).toBe(1));

    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
    await waitFor(() => expect(urls.some((u) => u.includes("next_token=tok-1"))).toBe(true));

    await userEvent.selectOptions(screen.getByLabelText("Status"), "denied");
    await waitFor(() => expect(urls.some((u) => u.includes("status=denied"))).toBe(true));

    // The first request under the new filter must carry NO stale token.
    const afterChange = urls.filter((u) => u.includes("status=denied"));
    expect(afterChange[0]).not.toContain("next_token");
  });

  /**
   * A failure fetching page N must not discard pages 1..N-1. `query.isError` is
   * true for ANY page's failure, so swapping the whole table for an ErrorState
   * would wipe rows the user has already paged through on a transient 503.
   */
  it("keeps already-loaded rows when the NEXT page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        call += 1;
        if (call === 1) {
          return HttpResponse.json({
            items: [
              {
                request_id: "r-first",
                requester: "alex.lee@example.org",
                provider: "aws",
                account_id: "123456789012",
                account_name: "demo-prod",
                role: "ReadOnlyAccess",
                status: "pending",
                justification: "Page one row",
                source: "slack",
                created_at: "2026-08-07T09:15:00+00:00",
                approver: null,
                resolved_at: null,
                granted_at: null,
                expires_at: null,
                denial_reason: null,
              },
            ],
            next_token: "page-2",
          });
        }
        return HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-first/ });
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));

    // The error is surfaced...
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    // ...without destroying what was already fetched.
    expect(screen.getByRole("link", { name: /r-first/ })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: /access requests/i })).toBeInTheDocument();
  });

  /**
   * The one case where gating Load more on `showErrorAlongside` alone is wrong.
   *
   * An empty FIRST page carrying a live token, whose Load more then fails,
   * leaves `isEmpty` true — so the error takes the `showErrorInstead` door
   * while `hasMore` is still true. Gating on `!showErrorAlongside` would leave
   * both Try again and Load more offering the same retry. Hence the gate is `!query.isError`.
   */
  it("offers only Try again, not Load more, when an empty first page's next page fails", async () => {
    const tokens: (string | null)[] = [];
    server.use(
      http.get(`${API_BASE}/v1/requests`, ({ request }) => {
        tokens.push(new URL(request.url).searchParams.get("next_token"));
        if (tokens.length === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        if (tokens.length === 3) {
          return HttpResponse.json({
            items: [{ ...REQUESTS[0], request_id: "r-recovered" }],
            next_token: null,
          });
        }
        return HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    expect(screen.getByRole("button", { name: /try again/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(await screen.findByRole("link", { name: /r-recovered/ })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(tokens).toEqual([null, "page-2", "page-2"]);
  });

  it("retries a failed refresh while retaining the previous rows", async () => {
    const tokens: (string | null)[] = [];
    server.use(
      http.get(`${API_BASE}/v1/requests`, ({ request }) => {
        tokens.push(new URL(request.url).searchParams.get("next_token"));
        if (tokens.length === 2) {
          return HttpResponse.json(
            { code: "transient", message: "Backend busy", request_id: "req-503" },
            { status: 503 },
          );
        }
        return HttpResponse.json({
          items: [{ ...REQUESTS[0], request_id: tokens.length === 1 ? "r-before" : "r-after" }],
          next_token: "page-2",
        });
      }),
    );
    const { queryClient } = renderApp(<RequestsPage />, { route: "/requests" });
    await screen.findByRole("link", { name: /r-before/ });
    await queryClient.refetchQueries({ queryKey: ["requests"] });
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    expect(screen.getByRole("link", { name: /r-before/ })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(await screen.findByRole("link", { name: /r-after/ })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /r-before/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(tokens).toEqual([null, null, null]);
  });

  it("surfaces the API error envelope including the request_id", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Backend exploded", request_id: "req-999" },
          { status: 500, headers: { "x-request-id": "req-999" } },
        ),
      ),
    );
    renderApp(<RequestsPage />, { route: "/requests" });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Backend exploded");
    expect(alert).toHaveTextContent("req-999");
  });

  /**
   * TASK 12 PROMOTION. This was previously a bare
   * `queryByRole("button", {name})` word ban over three verbs, which left two
   * shapes proven exploitable on the Audit page wide open here:
   * `<div role="button">Revoke</div>` (not a `button` role query match in the
   * hand-rolled form) and `<input type="submit" value="Revoke">` (name lives in
   * `value`, invisible to a textContent read). The shared enumeration in
   * src/test/readOnly.ts closes both.
   *
   * Requests' allowlist is the widest of the four pages because its rows
   * EXPAND: each row's toggle is a real button whose accessible name is
   * "Show details for r-1005" / "Hide details for r-1005". Those are read-only
   * affordances — they reveal already-fetched detail and issue nothing.
   */
  const ALLOWED_CONTROLS = [
    /^Download aggregate CSV$/,
    /^clear filters$/i,
    /^load more$/i,
    /^loading…$/i,
    /^try again$/i,
    // The row expanders. The trailing glyph (▸/▾) is aria-hidden but still
    // contributes to textContent, so the pattern must not be anchored at $.
    /^(show|hide) details for \S+/i,
    // Request-id links to the detail page. Named by the id alone, so the
    // pattern is the id SHAPE — a link named "Revoke" pointing at a legitimate
    // /requests/ href does not match this and is rejected.
    /^r-\w+$/i,
    // Task 9: the New Request entry point. It creates a NEW request through
    // the normal approval flow — never an approve/deny/revoke action — so it
    // belongs on this page's allowlist rather than under the ban this test
    // enforces for admin actions.
    /^new request$/i,
    // The dialog's own close/cancel affordances, visible only while it's open.
    /^close$/i,
    /^cancel$/i,
  ];

  it("renders no approve, deny, or revoke control anywhere on the page", async () => {
    const { container } = renderApp(<RequestsPage />, { route: "/requests" });
    await within(container).findByRole("link", { name: /r-1005/ });

    expectOnlyReadOnlyControls(container, { allow: ALLOWED_CONTROLS });

    // Layered word ban over the same hardened element set.
    for (const el of container.querySelectorAll(CONTROL_SELECTOR)) {
      expect(controlName(el)).not.toMatch(/approve|deny|revoke/i);
    }
    for (const name of [/approve/i, /deny/i, /revoke/i]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  /**
   * The expanded state renders MORE markup than the collapsed one — a control
   * living only inside the detail panel would never be seen by the test above.
   */
  it("renders only read-only controls with a row expanded", async () => {
    const { container } = renderApp(<RequestsPage />, { route: "/requests" });
    const toggles = await within(container).findAllByRole("button", { name: /show details/i });
    await userEvent.click(toggles[0]);
    await within(container).findByRole("button", { name: /hide details/i });

    expectOnlyReadOnlyControls(container, { allow: ALLOWED_CONTROLS });
  });

  describe("auto-poll while non-terminal (Feature 3)", () => {
    // waitFor's own polling setTimeout only auto-detects *jest* fake timers;
    // `shouldAdvanceTime: true` lets real time keep the fake clock moving so
    // waitFor/MSW still resolve, while advanceTimersByTimeAsync jumps the
    // 10s poll interval on demand.
    beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
    afterEach(() => vi.useRealTimers());

    it("polls again after 10s while a loaded row is non-terminal", async () => {
      const urls = captureUrls({
        items: [
          {
            request_id: "r-poll",
            requester: "alex.lee@example.org",
            provider: "aws",
            account_id: "123456789012",
            account_name: "demo-prod",
            role: "ReadOnlyAccess",
            status: "grant_pending",
            justification: "Polling test",
            source: "web",
            created_at: "2026-08-08T06:30:00+00:00",
            approver: "admin@example.org",
            resolved_at: "2026-08-08T06:31:00+00:00",
            granted_at: null,
            expires_at: null,
            denial_reason: null,
          },
        ],
        next_token: null,
      });
      renderApp(<RequestsPage />, { route: "/requests" });
      await waitFor(() => expect(urls.length).toBe(1));

      await vi.advanceTimersByTimeAsync(10_000);
      await waitFor(() => expect(urls.length).toBe(2));
    });

    it("stops polling once the loaded row settles to a terminal status", async () => {
      let call = 0;
      server.use(
        http.get(`${API_BASE}/v1/requests`, () => {
          call += 1;
          return HttpResponse.json({
            items: [
              {
                request_id: "r-poll",
                requester: "alex.lee@example.org",
                provider: "aws",
                account_id: "123456789012",
                account_name: "demo-prod",
                role: "ReadOnlyAccess",
                status: call === 1 ? "grant_pending" : "approved",
                justification: "Polling test",
                source: "web",
                created_at: "2026-08-08T06:30:00+00:00",
                approver: "admin@example.org",
                resolved_at: "2026-08-08T06:31:00+00:00",
                granted_at: null,
                expires_at: null,
                denial_reason: null,
              },
            ],
            next_token: null,
          });
        }),
      );
      renderApp(<RequestsPage />, { route: "/requests" });
      await screen.findByRole("link", { name: /r-poll/ });
      expect(call).toBe(1);

      await vi.advanceTimersByTimeAsync(10_000);
      await waitFor(() => expect(call).toBe(2));

      // Now terminal (`approved`) — no further poll.
      await vi.advanceTimersByTimeAsync(30_000);
      expect(call).toBe(2);
    });
  });
});

it("updates the access summary as pages load and filters change", async () => {
  renderApp(<RequestsPage />, { route: "/requests" });
  const summary = await screen.findByRole("region", { name: "Access summary" });
  expect(summary).toHaveTextContent("Partial results");
  expect(summary).toHaveTextContent("Unique requests2");
  await userEvent.click(screen.getByRole("button", { name: /load more/i }));
  await waitFor(() => expect(summary).toHaveTextContent("Unique requests4"));
  await userEvent.selectOptions(screen.getByLabelText("Status"), "granted");
  const filtered = await screen.findByRole("region", { name: "Access summary" });
  expect(filtered).toHaveTextContent("All pages loaded");
  expect(filtered).toHaveTextContent("Unique requests1");
});

describe("RequestsPage as a view-only role holder", () => {
  it("offers and applies the Requester filter, with no action buttons", async () => {
    setMockIdentity(meWithPermissions({ requests: "read" }));
    const queries: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname === "/v1/requests") queries.push(url.searchParams.get("requester") ?? "");
    });
    renderApp(<RequestsPage />, { route: "/?requester=alex" });

    expect(await screen.findByLabelText("Requester")).toHaveValue("alex");
    await screen.findByRole("table");
    expect(queries).toContain("alex");
    expect(screen.queryByRole("button", { name: /approve|deny|revoke/i })).not.toBeInTheDocument();
  });

  it("drops the Requester filter for a viewer of some other area", async () => {
    setMockIdentity(meWithPermissions({ audit: "read" }));
    const queries: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname === "/v1/requests") queries.push(url.searchParams.get("requester") ?? "");
    });
    renderApp(<RequestsPage />, { route: "/?requester=alex" });

    await screen.findByRole("table");
    expect(screen.queryByLabelText("Requester")).not.toBeInTheDocument();
    expect(queries.every((q) => q === "")).toBe(true);
  });
});

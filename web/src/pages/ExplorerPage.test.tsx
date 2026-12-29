import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { renderApp } from "../test/render";
import {
  CONTROL_SELECTOR,
  controlName,
  expectOnlyReadOnlyControls,
} from "../test/readOnly";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER, meWithPermissions } from "../mocks/data";
import { ExplorerPage } from "./ExplorerPage";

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
 * FIXTURE REALITY (src/mocks/data.ts `GRANTS`) — two rows, and that is all:
 *   r-1002  granted        aws / demo-prod (123456789012) / AdministratorAccess
 *   r-1005  grant_pending  aws / demo-prod (123456789012) / ReadOnlyAccess
 * Both are requester `alex.lee@example.org`. There is NO expired grant and
 * no alicloud grant — the brief's assertion 2 cited `alicloud-dev`, which is a
 * fixture of `REQUESTS` (r-1004), not of `GRANTS`. See the assertion-2 test.
 *
 * PAGINATION: the default `/v1/grants` handler returns `next_token: null`
 * ALWAYS — it does not slice pages the way `/v1/requests` does. Every
 * pagination behaviour below therefore installs its own `server.use` override.
 * The shared handler and fixtures are deliberately left alone: HomePage (Task
 * 9) asserts against these same two rows.
 */

/** One grant row in the shipped wire shape, overridable per test. */
function grant(overrides: Record<string, unknown> = {}) {
  return {
    request_id: "g-1",
    requester: "alex.lee@example.org",
    provider: "aws",
    account_id: "123456789012",
    account_name: "demo-prod",
    role: "AdministratorAccess",
    status: "granted",
    granted_at: "2026-08-07T11:05:30+00:00",
    expires_at: "2026-08-07T23:05:00+00:00",
    source: "web",
    ...overrides,
  };
}

/** Install a handler capturing every query string the page issues. */
function captureUrls(
  response: { items: unknown[]; next_token: string | null } = { items: [], next_token: null },
) {
  const urls: string[] = [];
  server.use(
    http.get(`${API_BASE}/v1/grants`, ({ request }) => {
      urls.push(new URL(request.url).search);
      return HttpResponse.json(response);
    }),
  );
  return urls;
}

describe("ExplorerPage", () => {
  it.each(["loading", "failure"] as const)("keeps legacy providers in Explorer while catalog is %s", async (state) => {
    setMockIdentity(ME_ADMIN);
    if (state === "loading") {
      server.use(http.get(`${API_BASE}/v1/providers`, async () => {
        await new Promise(() => {});
        return HttpResponse.json({ items: [] });
      }));
    } else {
      server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ error: "unavailable" }, { status: 500 })));
    }
    renderApp(<ExplorerPage />);
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    for (const label of ["AWS", "Tencent", "Alibaba Cloud"]) {
      expect(within(select).getByRole("option", { name: label })).toBeInTheDocument();
    }
  });

  it("drops a GovCloud deep link absent from the non-admin catalog and grant query", async () => {
    const urls = captureUrls();
    server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws", display_name: "AWS", family: "aws" },
    ] })));
    setMockIdentity(ME_USER);
    renderApp(<ExplorerPage />, { route: "/explorer?provider=aws-gov" });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    await waitFor(() => expect(urls.length).toBeGreaterThan(0));
    expect(select.value).toBe("");
    expect(urls.every((url) => !new URLSearchParams(url).has("provider"))).toBe(true);
  });

  it("holds a GovCloud deep link until identity and the admin catalog resolve", async () => {
    const urls = captureUrls();
    let releaseMe!: () => void;
    const delayedMe = new Promise<void>((resolve) => { releaseMe = resolve; });
    let enabledCatalogLoaded = false;
    server.use(
      http.get(`${API_BASE}/v1/me`, async () => {
        await delayedMe;
        return HttpResponse.json(ME_ADMIN);
      }),
      http.get(`${API_BASE}/v1/providers`, ({ request }) => {
        const scope = new URL(request.url).searchParams.get("scope");
        if (!scope) enabledCatalogLoaded = true;
        return HttpResponse.json({ items: scope ? [
          { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
          { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
          { id: "aws", display_name: "AWS", family: "aws" },
          { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
        ] : [
          { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
          { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
          { id: "aws", display_name: "AWS", family: "aws" },
        ] });
      }),
    );
    setMockIdentity(ME_ADMIN);
    renderApp(<ExplorerPage />, { route: "/explorer?provider=aws-gov" });
    await waitFor(() => expect(enabledCatalogLoaded).toBe(true));
    expect(urls).toEqual([]);
    releaseMe();
    await waitFor(() => expect(urls).toEqual(["?active=true&provider=aws-gov"]));
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("aws-gov");
  });

  it("loads all providers for an admin and never requests all providers for a non-admin", async () => {
    const scopes: string[] = [];
    server.use(http.get(`${API_BASE}/v1/providers`, ({ request }) => {
      scopes.push(new URL(request.url).searchParams.get("scope") ?? "default");
      return HttpResponse.json({ items: [
        { id: "aws", display_name: "AWS", family: "aws" },
        { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      ] });
    }));
    setMockIdentity(ME_ADMIN);
    renderApp(<ExplorerPage />);
    expect(await screen.findByRole("option", { name: "AWS GovCloud" })).toBeInTheDocument();
    await waitFor(() => expect(scopes).toContain("all"));

    server.resetHandlers();
    scopes.length = 0;
    server.use(http.get(`${API_BASE}/v1/providers`, ({ request }) => {
      scopes.push(new URL(request.url).searchParams.get("scope") ?? "default");
      return HttpResponse.json({ items: [{ id: "aws", display_name: "AWS", family: "aws" }] });
    }));
    setMockIdentity(ME_USER);
    renderApp(<ExplorerPage />);
    await waitFor(() => expect(scopes).toContain("default"));
    expect(scopes).not.toContain("all");
  });
  // Brief assertion 1.
  it("renders a semantic table of active grants with column headers", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const table = await screen.findByRole("table", { name: /active grants/i });
    for (const header of ["User", "Provider", "Account", "Role", "Granted", "Expires", "Status"]) {
      expect(
        within(table).getByRole("columnheader", { name: new RegExp(header, "i") }),
      ).toBeInTheDocument();
    }
  });

  it("uses a real table element, never a div grid", async () => {
    const { container } = renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    expect(container.querySelector("table")).not.toBeNull();
    expect(container.querySelector('[role="grid"]')).toBeNull();
    for (const th of container.querySelectorAll("thead th")) {
      expect(th.getAttribute("scope")).toBe("col");
    }
  });

  it("renders exactly one h1", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  /**
   * Brief assertion 2, RE-SPEC'D against the real fixtures.
   *
   * Positive half: BOTH grant rows render, including the `grant_pending` one.
   * `?active=true` is the SERVER's definition of active and legitimately
   * includes a still-provisioning grant — client-filtering it out would hide
   * access that is about to exist. Grants reuse the eleven-member REQUEST
   * status vocabulary, so there is nothing to special-case.
   *
   * Negative half: `alicloud-dev` / `r-1004` is absent NOT because it is
   * expired (the brief's stated rationale) but because it is a fixture of
   * REQUESTS and was never a grant at all. The assertion still discriminates:
   * it fails the moment this page reads `/v1/requests`.
   */
  it("renders the grants the API returns, including still-provisioning ones", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const table = within(await screen.findByRole("table", { name: /active grants/i }));
    expect(table.getByText("AdministratorAccess")).toBeInTheDocument();
    expect(table.getByText("ReadOnlyAccess")).toBeInTheDocument();
    // Humanised chip, not raw snake_case — no grant-specific status vocabulary.
    // Scoped to <tbody>: "Granted" is also the column header's text.
    const body = within(
      screen.getByRole("table", { name: /active grants/i }).querySelector("tbody") as HTMLElement,
    );
    expect(body.getByText("Grant pending")).toBeInTheDocument();
    expect(body.getByText("Granted")).toBeInTheDocument();
    // A REQUESTS-only fixture: present only if this page queried the wrong endpoint.
    expect(screen.queryByText("alicloud-dev")).not.toBeInTheDocument();
    expect(screen.queryByText(/r-1004/)).not.toBeInTheDocument();
  });

  it("shows the account name beside a monospaced account id", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const table = await screen.findByRole("table", { name: /active grants/i });
    expect(within(table).getAllByText("demo-prod").length).toBe(2);
    expect(within(table).getAllByText("123456789012").length).toBe(2);
  });

  it("renders a null account_name as a dash, never the string 'null'", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () =>
        HttpResponse.json({
          items: [grant({ request_id: "g-null", account_name: null, account_id: "200000000001" })],
          next_token: null,
        }),
      ),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const table = await screen.findByRole("table", { name: /active grants/i });
    expect(within(table).queryByText("null")).not.toBeInTheDocument();
    expect(within(table).getByText("200000000001")).toBeInTheDocument();
  });

  it("renders timestamps in the viewer's locale, never a raw ISO string", async () => {
    const { container } = renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    // No raw ISO ANYWHERE, including attributes — so no <time dateTime={iso}>.
    expect(container.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
    expect(screen.getAllByText(/Aug 07, 2026/).length).toBeGreaterThan(0);
  });

  it("renders a dash for a grant with no granted_at or expires_at", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const table = await screen.findByRole("table", { name: /active grants/i });
    // r-1005 has both null; the row must not print "null" or "Invalid Date".
    expect(within(table).queryByText("null")).not.toBeInTheDocument();
    expect(within(table).queryByText(/invalid date/i)).not.toBeInTheDocument();
  });

  // Brief assertion 3.
  it("sends active=true on the initial request", async () => {
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await waitFor(() => expect(urls.length).toBe(1));
    expect(urls[0]).toContain("active=true");
  });

  /**
   * A HOSTILE URL is the whole point of this guard, so the route must actually
   * carry `?active=false` — asserting the absence of `active=false` from a URL
   * that never mentioned `active` passes trivially and discriminates nothing.
   *
   * The stakes: `buildQuery` (client.ts) skips only `undefined`/`null`/`""` and
   * deliberately KEEPS `false`, so a `false` reaching the filters WOULD
   * serialize to `active=false` and earn a 422 `unsupported_filter`. The
   * hard-coded `active: true` in `grantFiltersFromSearchParams` is the single
   * point of defense, so this asserts the POSITIVE outcome (active=true still
   * goes out) as well as the negative.
   */
  it("forces active=true even when the URL demands active=false", async () => {
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer?active=false" });
    await waitFor(() => expect(urls.length).toBe(1));
    expect(urls[0]).toContain("active=true");
    expect(urls.some((u) => u.includes("active=false"))).toBe(false);
  });

  /**
   * Brief assertion 4, RE-SPEC'D. There is NO `q` param on `/v1/grants` — the
   * shipped params are `active, provider, requester, account, limit,
   * next_token` — so free text maps onto `requester` and `account`.
   *
   * Filter tests assert on the REQUEST URL rather than on a filtered row set:
   * both grant fixtures are identical on every filterable field, so a row-set
   * assertion could not discriminate a working filter from a no-op.
   */
  it("debounces the User filter into a single requester= request", async () => {
    // The Requester/User filter is for admins and `requests` viewers:
    // `requester=` is discarded for everyone else, so the field is not
    // rendered for them (pages/__tests__/requesterFilter.test.tsx).
    // This test is about the filter's BEHAVIOUR, so it runs as an admin.
    setMockIdentity(ME_ADMIN);
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await waitFor(() => expect(urls.length).toBe(1));
    await userEvent.type(screen.getByLabelText("User"), "alex");
    await waitFor(() => expect(urls.some((u) => u.includes("requester=alex"))).toBe(true), {
      timeout: 2000,
    });
    expect(urls.filter((u) => u.includes("requester=")).length).toBe(1);
  });

  it("debounces the Account filter into a single account= request", async () => {
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await waitFor(() => expect(urls.length).toBe(1));
    await userEvent.type(screen.getByLabelText("Account ID"), "demo");
    await waitFor(() => expect(urls.some((u) => u.includes("account=demo")).valueOf()).toBe(true), {
      timeout: 2000,
    });
    expect(urls.filter((u) => u.includes("account=")).length).toBe(1);
  });

  // Brief assertion 5, re-spec'd onto the two real text params.
  it("seeds both text filters from the URL on mount", async () => {
    // The Requester/User filter is for admins and `requests` viewers:
    // `requester=` is discarded for everyone else, so the field is not
    // rendered for them (pages/__tests__/requesterFilter.test.tsx).
    // This test is about the filter's BEHAVIOUR, so it runs as an admin.
    setMockIdentity(ME_ADMIN);
    renderApp(<ExplorerPage />, { route: "/explorer?requester=alex&account=demo" });
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("User").value).toBe("alex"));
    expect(screen.getByLabelText<HTMLInputElement>("Account ID").value).toBe("demo");
  });

  /**
   * An admin page load costs EXACTLY TWO queries, and this pins both shapes.
   *
   * `requester=` is parsed out of the URL until `useMe()`
   * resolves, which fails CLOSED by design (lib/searchParams.ts `Viewer`) so
   * that an unresolved identity never flashes an admin control. The
   * consequence is a deliberate double fetch: query 1 goes out under the
   * non-admin filter set, identity settles as admin, the filters are
   * re-derived and query 2 goes out with `requester=`.
   *
   * Asserting an exact count and an exact shape per query, rather than "some
   * request eventually carried requester=", is what makes this a PIN. The
   * looser form would also pass if the param arrived on an unrelated later
   * refetch, or if the page fired three queries -- i.e. it would document the
   * behaviour while failing to catch a regression in it. If a change makes
   * this page fetch once (identity known before first paint) or three times,
   * that is a real change to admin request volume and this test must be the
   * thing that says so.
   *
   * Note the cost ordering: the FIRST query is the WIDER one -- unnarrowed by
   * requester, so it reads a full-tenant page -- on every filtered admin load.
   */
  it("fires exactly two queries on an admin load: unscoped, then requester-scoped", async () => {
    setMockIdentity(ME_ADMIN);
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer?requester=alex&account=demo" });

    await waitFor(() => expect(urls.length).toBe(2));

    // Query 1: pre-identity, so the gated `requester=` is absent -- but every
    // NON-admin filter is already applied, so the fail-closed default narrows
    // what it can rather than dropping the filter set wholesale.
    expect(urls[0]).not.toContain("requester=");
    expect(urls[0]).toContain("account=demo");

    // Query 2: identity resolved to admin, filters re-derived.
    expect(urls[1]).toContain("requester=alex");
    expect(urls[1]).toContain("account=demo");

    // And it SETTLES there: no third query once identity is known. The
    // waitFor above resolves the instant the count reaches 2, so without this
    // a later arrival would go unseen. It bounds the fetch count only -- it is
    // NOT a render-loop guard: react-query dedupes on the SERIALIZED key, so
    // re-deriving `filters` into a fresh object each render refetches nothing
    // and would not fail here. Verified by mutation.
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(urls.length).toBe(2);
  });

  // Brief assertion 6.
  it("sends the chosen provider as a query param and re-queries", async () => {
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await waitFor(() => expect(urls.length).toBe(1));
    await userEvent.selectOptions(screen.getByLabelText("Provider"), "aws");
    await waitFor(() => expect(urls.some((u) => u.includes("provider=aws"))).toBe(true));
  });

  it("drops a provider value outside the shipped vocabulary", async () => {
    const urls = captureUrls();
    renderApp(<ExplorerPage />, { route: "/explorer?provider=gcp" });
    await waitFor(() => expect(urls.length).toBe(1));
    // A hand-edited URL must not produce a 422 from FastAPI's Literal check.
    expect(urls[0]).not.toContain("provider=gcp");
  });

  // Brief assertion 7, re-spec'd: three controls, not two.
  it("clears all filters back to an unfiltered query", async () => {
    // The Requester/User filter is for admins and `requests` viewers:
    // `requester=` is discarded for everyone else, so the field is not
    // rendered for them (pages/__tests__/requesterFilter.test.tsx).
    // This test is about the filter's BEHAVIOUR, so it runs as an admin.
    setMockIdentity(ME_ADMIN);
    renderApp(<ExplorerPage />, {
      route: "/explorer?provider=aws&requester=alex&account=demo",
    });
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("aws"),
    );
    await userEvent.click(screen.getByRole("button", { name: /clear filters/i }));
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("");
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("User").value).toBe(""));
    expect(screen.getByLabelText<HTMLInputElement>("Account ID").value).toBe("");
  });

  /**
   * Offering ROLE search would be a lie: `/v1/grants` has no role parameter, so
   * any role box could only filter the pages already loaded and would silently
   * under-report. Recorded as a Phase 4 API gap instead.
   */
  it("offers no role filter, which the API cannot serve", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    expect(screen.queryByLabelText(/role/i)).not.toBeInTheDocument();
  });

  // Brief assertion 8.
  it("shows the terminal empty state when no active grants match", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => HttpResponse.json({ items: [], next_token: null })),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    expect(await screen.findByTestId("empty-terminal")).toBeInTheDocument();
    expect(screen.queryByTestId("empty-more-pages")).not.toBeInTheDocument();
    expect(screen.getByText(/no active grants match/i)).toBeInTheDocument();
  });

  /**
   * Reconciliation §7 — THE highest-risk behaviour in this project.
   *
   * The API filters for authorization AFTER reading each DynamoDB page, so
   * `{items: [], next_token: "t"}` means "nothing for you on THIS page, more
   * pages follow". Deriving "has more" from `items.length` strands the user.
   */
  it("still renders Load more for an empty page carrying a live next_token", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () =>
        HttpResponse.json({ items: [], next_token: "page-2" }),
      ),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    expect(await screen.findByRole("button", { name: /load more/i })).toBeInTheDocument();
  });

  it("does not claim iteration is complete while an empty page carries a token", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () =>
        HttpResponse.json({ items: [], next_token: "page-2" }),
      ),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("button", { name: /load more/i });
    // The POSITIVE state is asserted with a throw-on-absence query: absence of
    // the terminal copy alone would also be satisfied by a still-loading page
    // or a typo'd testid, proving nothing.
    expect(screen.getByTestId("empty-more-pages")).toBeInTheDocument();
    expect(screen.queryByTestId("empty-terminal")).not.toBeInTheDocument();
  });

  it("finds rows by paging past an empty page with a live token", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => {
        call += 1;
        if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        return HttpResponse.json({
          items: [grant({ request_id: "g-late", role: "LateArrivalRole" })],
          next_token: null,
        });
      }),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
    expect(await screen.findByText("LateArrivalRole")).toBeInTheDocument();
  });

  // Brief assertion 11, both directions.
  it("hides Load more once next_token is null", async () => {
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument();
  });

  it("appends the next page rather than replacing the loaded rows", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => {
        call += 1;
        if (call === 1) {
          return HttpResponse.json({
            items: [grant({ request_id: "g-page1", role: "PageOneRole" })],
            next_token: "page-2",
          });
        }
        return HttpResponse.json({
          items: [grant({ request_id: "g-page2", role: "PageTwoRole" })],
          next_token: null,
        });
      }),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByText("PageOneRole");
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));
    expect(await screen.findByText("PageTwoRole")).toBeInTheDocument();
    expect(screen.getByText("PageOneRole")).toBeInTheDocument();
  });

  // §7b: a next_token is bound to the filter set that minted it — replaying one
  // after a filter change is 400 invalid_next_token.
  it("restarts pagination from a clean token when a filter changes", async () => {
    const urls = captureUrls({ items: [], next_token: "tok-1" });
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await waitFor(() => expect(urls.length).toBe(1));

    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
    await waitFor(() => expect(urls.some((u) => u.includes("next_token=tok-1"))).toBe(true));

    await userEvent.selectOptions(screen.getByLabelText("Provider"), "tencent");
    await waitFor(() => expect(urls.some((u) => u.includes("provider=tencent"))).toBe(true));

    const afterChange = urls.filter((u) => u.includes("provider=tencent"));
    expect(afterChange[0]).not.toContain("next_token");
  });

  /**
   * A failure fetching page N must not discard pages 1..N-1. `query.isError` is
   * true for ANY page's failure, so swapping the whole table for an ErrorState
   * would wipe rows the user already paged through on a transient 503.
   */
  it("keeps already-loaded rows when the NEXT page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => {
        call += 1;
        if (call === 1) {
          return HttpResponse.json({
            items: [grant({ request_id: "g-first", role: "SurvivingRole" })],
            next_token: "page-2",
          });
        }
        return HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByText("SurvivingRole");
    await userEvent.click(screen.getByRole("button", { name: /load more/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    // ...without destroying what was already fetched.
    expect(screen.getByText("SurvivingRole")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: /active grants/i })).toBeInTheDocument();
  });

  /**
   * The one case where gating Load more on `showErrorAlongside` alone is wrong.
   *
   * An empty FIRST page carrying a live token, whose Load more then fails,
   * leaves `isEmpty` true — so the error takes the `showErrorInstead` door
   * while `hasMore` is still true. Gating on `!showErrorAlongside` would leave
   * BOTH controls on screen: "Try again" (refetch) beside "Load more"
   * (fetchNextPage), two buttons firing two different requests for what looks
   * like one action. Hence the gate is `!query.isError`.
   */
  it("offers only Try again, not Load more, when an empty first page's next page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => {
        call += 1;
        if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        return HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await userEvent.click(await screen.findByRole("button", { name: /load more/i }));

    // The POSITIVE state: the error is surfaced with its single retry control.
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    expect(screen.getByRole("button", { name: /try again/i })).toBeInTheDocument();
    // ...and Load more is gone, so there is exactly one retry affordance.
    expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument();
  });

  // Brief assertion 9.
  it("renders a 403 as an alert carrying the envelope message", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () =>
        HttpResponse.json(
          {
            code: "not_authorized",
            message: "Administrator privileges are required",
            request_id: "req-403",
          },
          { status: 403, headers: { "x-request-id": "req-403" } },
        ),
      ),
    );
    renderApp(<ExplorerPage />, { route: "/explorer" });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Administrator privileges are required");
    expect(alert).toHaveTextContent("req-403");
    // An initial-load failure replaces the table entirely.
    expect(screen.queryByRole("table", { name: /active grants/i })).not.toBeInTheDocument();
  });

  /**
   * Brief assertion 10 — Phase 3b is READ-ONLY end to end.
   *
   * TASK 12 PROMOTION. This previously enumerated its own element list, which
   * omitted `input[type=submit]` and read names from `textContent` only. Both
   * gaps were proven exploitable on the Audit page in Task 11:
   * `<input type="submit" value="Revoke">` carries its label in `value`, so it
   * presented as unnamed and passed. The enumeration now comes from the shared
   * src/test/readOnly.ts, so this page inherits those closures.
   *
   * The word ban is kept LAYERED ON TOP rather than replaced: the two checks
   * are not comparable. The allowlist catches an action control whose copy
   * nobody thought to ban ("Terminate session"); the word ban catches a control
   * that somehow acquired an allowed NAME. Explorer's vocabulary safely permits
   * a word ban on CONTROLS — note it is scoped to controls and not to page
   * text, because the page description honestly says access "is revoked from
   * Slack or on expiry" and banning that sentence would forbid a true statement.
   */
  const ALLOWED_CONTROLS = [/^clear filters$/i, /^load more$/i, /^loading…$/i, /^try again$/i];

  it("renders no revoke, approve, or deny control anywhere on the page", async () => {
    const { container } = renderApp(<ExplorerPage />, { route: "/explorer" });
    // Scoped to THIS render's container: `screen` is document-scoped, so a
    // document-wide find would be satisfied by another render's table and could
    // return while this container is still showing skeletons.
    await within(container).findByRole("table", { name: /active grants/i });

    expectOnlyReadOnlyControls(container, { allow: ALLOWED_CONTROLS });

    // Layered word ban, over the SAME hardened element set the shared guard
    // uses — so a `<div role=button>Revoke</div>` is word-banned too, which the
    // previous hand-rolled selector list would also have caught but an
    // `<input type=submit value="Revoke">` would not.
    for (const el of container.querySelectorAll(CONTROL_SELECTOR)) {
      expect(controlName(el)).not.toMatch(/revoke|approve|deny|extend/i);
    }
    for (const name of [/revoke/i, /approve/i, /deny/i, /extend/i]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name })).not.toBeInTheDocument();
    }
  });
});

describe("ExplorerPage as a view-only role holder", () => {
  it("offers and applies the User filter, with no action buttons", async () => {
    setMockIdentity(meWithPermissions({ requests: "read" }));
    const queries: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname === "/v1/grants") queries.push(url.searchParams.get("requester") ?? "");
    });
    renderApp(<ExplorerPage />, { route: "/?requester=alex" });

    expect(await screen.findByLabelText("User")).toHaveValue("alex");
    await screen.findByRole("table");
    expect(queries).toContain("alex");
    expect(screen.queryByRole("button", { name: /approve|deny|revoke/i })).not.toBeInTheDocument();
  });

  it("drops the User filter for a viewer of some other area", async () => {
    setMockIdentity(meWithPermissions({ audit: "read" }));
    const queries: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname === "/v1/grants") queries.push(url.searchParams.get("requester") ?? "");
    });
    renderApp(<ExplorerPage />, { route: "/?requester=alex" });

    await screen.findByRole("table");
    expect(screen.queryByLabelText("User")).not.toBeInTheDocument();
    expect(queries.every((q) => q === "")).toBe(true);
  });

  it("asks for the full provider list", async () => {
    setMockIdentity(meWithPermissions({ requests: "read" }));
    const urls: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      urls.push(url.pathname + url.search);
    });
    renderApp(<ExplorerPage />);
    await waitFor(() => expect(urls).toContain("/v1/providers?scope=all"));
  });
});

describe("ExplorerPage as a requests editor", () => {
  it("offers Revoke on every row, the holder's own grant included", async () => {
    setMockIdentity(meWithPermissions({ requests: "edit" }));
    renderApp(<ExplorerPage />, { route: "/explorer" });
    await screen.findByRole("table", { name: /active grants/i });
    expect(await screen.findAllByRole("button", { name: /revoke access/i })).toHaveLength(2);
  });
});

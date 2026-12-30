import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";
import { renderApp } from "../test/render";
import { expectOnlyReadOnlyControls as expectOnlyReadOnly } from "../test/readOnly";
import { server } from "../mocks/server";
import { API_BASE } from "../mocks/handlers";
import { setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER, meWithPermissions } from "../mocks/data";
import { AuditPage } from "./AuditPage";

// MSW is not started globally (src/test/setup.ts is jest-dom + cleanup only),
// so every page test stands up its own server — see task-6-report concern 1.
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  // `identity` is MODULE state in handlers.ts, not a handler override —
  // resetHandlers() does NOT restore it. Leaving it admin would silently grant
  // every later test in this process an admin view of a gated page.
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

/**
 * `/v1/audit` is for admins and `audit` viewers (anyone else is 403
 * `not_authorized` before any query runs). The default mock identity is
 * `ME_USER` (`is_admin: false`), so every test that expects a TABLE must make
 * the caller an admin first. `asAdmin()` is that switch.
 */
function asAdmin() {
  setMockIdentity(ME_ADMIN);
}

/**
 * FIXTURE REALITY (src/mocks/data.ts `AUDIT`) — five rows:
 *   e-1  2026-08-07T11:00  alex…  user    request.created   aws      r-1002
 *   e-2  2026-08-07T11:05  admin… user    request.approved  aws      r-1002
 *   e-3  2026-08-07T11:05:30 system system grant.created    aws      r-1002
 *   e-4  2026-08-06T08:30  admin… user    request.denied    tencent  r-1003
 *   e-5  2026-08-08T02:00  system system  sync.completed    null     null
 *
 * Table tests pin an EXPLICIT `?from_date=…&to_date=…` covering 2026-08-01..09
 * rather than relying on the default `lastNDays(7)` window: the default is
 * computed from the real clock, so a fixture-covering window today becomes an
 * empty one next week and the test would rot into a ghost hunt. The default
 * range gets its own fake-timer test.
 */
const RANGE = "from_date=2026-08-01&to_date=2026-08-09";
const ROUTE = `/audit?${RANGE}`;

/** One audit row in the shipped wire shape, overridable per test. */
function event(overrides: Record<string, unknown> = {}) {
  return {
    event_id: "e-x",
    timestamp: "2026-08-07T11:00:00+00:00",
    actor: "alex.lee@example.org",
    actor_type: "user",
    action: "request.created",
    provider: "aws",
    request_id: "r-1002",
    details: null,
    ...overrides,
  };
}

/**
 * Query within the table BODY.
 *
 * Row text and the Action dropdown's option labels are the SAME strings by
 * design — both come from `humanizeAction`, which is the point of having one
 * definition. A document-scoped `findByText("Grant revoked")` therefore matches
 * the `<option>` immediately, before any row exists, and a test awaiting it
 * would race ahead of the data it means to assert on. Every row assertion is
 * scoped here instead.
 */
async function findTableBody() {
  const table = await screen.findByRole("table", { name: /audit log/i });
  return within(table.querySelector("tbody") as HTMLElement);
}

/**
 * Install a handler capturing every query string the page issues.
 *
 * Filter tests assert on the REQUEST URL rather than on a filtered row set: the
 * page forwards filters to the API and renders whatever comes back, so a
 * row-set assertion could not tell a working filter from a no-op handler.
 */
function captureUrls(
  response: { items: unknown[]; next_token: string | null } = { items: [], next_token: null },
) {
  const urls: string[] = [];
  server.use(
    http.get(`${API_BASE}/v1/audit`, ({ request }) => {
      urls.push(new URL(request.url).search);
      return HttpResponse.json(response);
    }),
  );
  return urls;
}

describe("AuditPage", () => {
  it.each(["loading", "failure"] as const)("keeps legacy providers in Audit while catalog is %s", async (state) => {
    asAdmin();
    if (state === "loading") {
      server.use(http.get(`${API_BASE}/v1/providers`, async () => {
        await new Promise(() => {});
        return HttpResponse.json({ items: [] });
      }));
    } else {
      server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ error: "unavailable" }, { status: 500 })));
    }
    renderApp(<AuditPage />, { route: `/audit?${RANGE}` });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    for (const label of ["AWS", "Tencent", "Alibaba Cloud"]) {
      expect(within(select).getByRole("option", { name: label })).toBeInTheDocument();
    }
  });

  it("drops a provider deep link absent from the audit catalog from selection and query", async () => {
    asAdmin();
    const urls: string[] = [];
    server.use(
      http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
        { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
        { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
        { id: "aws", display_name: "AWS", family: "aws" },
      ] })),
      http.get(`${API_BASE}/v1/audit`, ({ request }) => {
        urls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    renderApp(<AuditPage />, { route: `/audit?${RANGE}&provider=aws-gov` });
    const select = await screen.findByLabelText<HTMLSelectElement>("Provider");
    await waitFor(() => expect(urls.length).toBeGreaterThan(0));
    expect(select.value).toBe("");
    expect(urls.every((url) => !new URLSearchParams(url).has("provider"))).toBe(true);
  });

  it("applies GovCloud from the admin catalog to Audit selection and query", async () => {
    asAdmin();
    const urls: string[] = [];
    server.use(
      http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
        { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
        { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
        { id: "aws", display_name: "AWS", family: "aws" },
        { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      ] })),
      http.get(`${API_BASE}/v1/audit`, ({ request }) => {
        urls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    renderApp(<AuditPage />, { route: `/audit?${RANGE}&provider=aws-gov` });
    await waitFor(() => expect(urls.some((url) => new URLSearchParams(url).get("provider") === "aws-gov")).toBe(true));
    expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("aws-gov");
  });

  it("holds an Audit provider deep link until the admin catalog resolves", async () => {
    asAdmin();
    const urls: string[] = [];
    let release!: () => void;
    const delayed = new Promise<void>((resolve) => { release = resolve; });
    server.use(
      http.get(`${API_BASE}/v1/providers`, async () => {
        await delayed;
        return HttpResponse.json({ items: [
          { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
          { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
          { id: "aws", display_name: "AWS", family: "aws" },
          { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
        ] });
      }),
      http.get(`${API_BASE}/v1/audit`, ({ request }) => {
        urls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    const { queryClient } = renderApp(<AuditPage />, { route: `/audit?${RANGE}&provider=aws-gov` });
    await waitFor(() => expect(queryClient.getQueryData(["me"])).toEqual(ME_ADMIN));
    expect(urls).toEqual([]);
    release();
    await waitFor(() => expect(urls).toEqual([`?from_date=2026-08-01&to_date=2026-08-09&provider=aws-gov`]));
  });

  it("requests the all-provider catalog only for admins", async () => {
    const scopes: string[] = [];
    server.use(http.get(`${API_BASE}/v1/providers`, ({ request }) => {
      scopes.push(new URL(request.url).searchParams.get("scope") ?? "default");
      return HttpResponse.json({ items: [
        { id: "aws", display_name: "AWS", family: "aws" },
        { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      ] });
    }));
    asAdmin();
    renderApp(<AuditPage />);
    expect(await screen.findByRole("option", { name: "AWS GovCloud" })).toBeInTheDocument();
    await waitFor(() => expect(scopes).toContain("all"));

    server.resetHandlers();
    scopes.length = 0;
    server.use(http.get(`${API_BASE}/v1/providers`, ({ request }) => {
      scopes.push(new URL(request.url).searchParams.get("scope") ?? "default");
      return HttpResponse.json({ items: [{ id: "aws", display_name: "AWS", family: "aws" }] });
    }));
    setMockIdentity(ME_USER);
    renderApp(<AuditPage />);
    await waitFor(() => expect(scopes).toContain("default"));
    expect(scopes).not.toContain("all");
  });
  // ---------------------------------------------------------------------
  // The admin gate — THREE states, and two of them are not "not an admin".
  // ---------------------------------------------------------------------

  describe("admin gate", () => {
    /**
     * Reconciliation §5.3. Task 6 hides the sidebar link for a non-admin, but a
     * DIRECT visit still lands here, and the page must refuse honestly rather
     * than render a blank or a misleading empty log.
     *
     * The POSITIVE state is asserted with a throw-on-absence query: asserting
     * only that the table is missing would also pass on a crashed render.
     */
    it("refuses a non-admin with an explicit message instead of a table", async () => {
      renderApp(<AuditPage />, { route: ROUTE });
      const refusal = await screen.findByTestId("audit-not-admin");
      expect(screen.queryByRole("region", { name: "Approval latency" })).toBeNull();
      expect(refusal).toHaveTextContent(/administrator/i);
      expect(screen.queryByRole("table", { name: /audit log/i })).not.toBeInTheDocument();
    });

    /**
     * Do not fire a request that is GUARANTEED to 403: it burns a round trip and
     * surfaces the refusal later than it needs to. This is the assertion that
     * makes the gate real rather than cosmetic — a render-only gate still hits
     * the network.
     */
    it("issues no audit request at all for a non-admin", async () => {
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByTestId("audit-not-admin");
      expect(urls.length).toBe(0);
    });

    /**
     * State two: `/v1/me` is still in flight. `me.data` is undefined, which is
     * NOT the same as `is_admin: false` — flashing the refusal here would
     * accuse a legitimate admin of not being one for as long as identity takes
     * to resolve.
     */
    it("does not flash the refusal while identity is still loading", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/me`, async () => {
          await delay(150);
          return HttpResponse.json(ME_ADMIN);
        }),
      );
      renderApp(<AuditPage />, { route: ROUTE });

      // The POSITIVE state while identity resolves: a busy region, not a refusal.
      expect(await screen.findByTestId("audit-busy")).toBeInTheDocument();
      expect(screen.queryByTestId("audit-not-admin")).not.toBeInTheDocument();

      // ...and once it resolves, the admin gets the table.
      expect(await screen.findByRole("table", { name: /audit log/i })).toBeInTheDocument();
      expect(screen.queryByTestId("audit-not-admin")).not.toBeInTheDocument();
    });

    /**
     * State three: `/v1/me` FAILED. `isPending` is false once a query errors, so
     * a naive `!me.data?.is_admin` check reads an errored identity as "not an
     * admin" and tells the user they lack a privilege that was never checked.
     */
    it("reports an identity failure as a failure, not as 'not an admin'", async () => {
      server.use(
        http.get(`${API_BASE}/v1/me`, () =>
          HttpResponse.json(
            { code: "internal_error", message: "Identity lookup failed", request_id: "req-me" },
            { status: 500, headers: { "x-request-id": "req-me" } },
          ),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Identity lookup failed");
      expect(alert).toHaveTextContent("req-me");
      // The refusal must NOT be what the user sees: nobody checked admin-ness.
      expect(screen.queryByTestId("audit-not-admin")).not.toBeInTheDocument();
    });

    it("issues no audit request when identity itself failed", async () => {
      const urls = captureUrls();
      server.use(
        http.get(`${API_BASE}/v1/me`, () =>
          HttpResponse.json(
            { code: "internal_error", message: "Identity lookup failed", request_id: "req-me" },
            { status: 500, headers: { "x-request-id": "req-me" } },
          ),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("alert");
      expect(urls.length).toBe(0);
    });

    it("shows an admin the table", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      expect(await screen.findByRole("table", { name: /audit log/i })).toBeInTheDocument();
    });
  });

  // ---------------------------------------------------------------------
  // Brief assertion 1 (re-spec'd by Correction 1): the default range.
  // ---------------------------------------------------------------------

  describe("default date range", () => {
    /**
     * `from_date`/`to_date` are REQUIRED on `/v1/audit` — omitting either is a
     * 422 — so a bare `/audit` must supply a range itself. `lastNDays(7)` from
     * lib/time.ts is inclusive on both ends and is safely inside the 31-day cap.
     *
     * The clock is faked so the expected day strings are exact rather than
     * "whatever today is": an assertion that recomputes `lastNDays` to build its
     * own expectation would pass against any implementation, including a wrong one.
     */
    it("sends the last 7 inclusive days as verbatim day strings on a bare /audit", async () => {
      asAdmin();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      vi.setSystemTime(new Date("2026-08-10T09:30:00Z"));
      try {
        const urls = captureUrls();
        renderApp(<AuditPage />, { route: "/audit" });
        await waitFor(() => expect(urls.length).toBe(1));
        // Seven inclusive days ending TODAY: 08-04 .. 08-10.
        expect(urls[0]).toContain("from_date=2026-08-04");
        expect(urls[0]).toContain("to_date=2026-08-10");
      } finally {
        vi.useRealTimers();
      }
    });

    /**
     * CORRECTION 1: `to_date` is INCLUSIVE. The deleted `isoDayRange` helper
     * expanded a range half-open (`to` = the day AFTER the chosen one); doing
     * that here would silently widen every window by a day and, at the cap,
     * turn a legal 31-day range into a 422.
     */
    it("sends to_date as the chosen day itself, never the day after", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-08-05&to_date=2026-08-07" });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).toContain("from_date=2026-08-05");
      expect(urls[0]).toContain("to_date=2026-08-07");
      // The half-open expansion this replaces would have sent 08-08.
      expect(urls[0]).not.toContain("to_date=2026-08-08");
      // And no ISO instants anywhere on the wire — these are day strings.
      expect(urls[0]).not.toMatch(/T\d{2}%3A|T\d{2}:/);
    });

    /** Pushed into the URL so the defaulted view is shareable and reloadable. */
    it("writes the defaulted range into the URL", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: "/audit" });
      await waitFor(() =>
        expect(screen.getByLabelText<HTMLInputElement>("From").value).toMatch(
          /^\d{4}-\d{2}-\d{2}$/,
        ),
      );
      expect(screen.getByLabelText<HTMLInputElement>("To").value).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    });

    /** A URL that already carries a range is authoritative — never overwritten. */
    it("does not overwrite a range the URL already carries", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-07-01&to_date=2026-07-05" });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).toContain("from_date=2026-07-01");
      expect(urls[0]).toContain("to_date=2026-07-05");
      expect(screen.getByLabelText<HTMLInputElement>("From").value).toBe("2026-07-01");
    });

    /**
     * A hand-edited half-range is not a valid query: `/v1/audit` requires BOTH
     * bounds. Defaulting the missing one keeps the page usable instead of
     * either 422-ing or refusing to render.
     */
    it("fills in a missing bound rather than sending a half range", async () => {
      asAdmin();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      vi.setSystemTime(new Date("2026-08-10T09:30:00Z"));
      try {
        const urls = captureUrls();
        renderApp(<AuditPage />, { route: "/audit?from_date=2026-08-05" });
        await waitFor(() => expect(urls.length).toBe(1));
        // With the clock frozen the filled bound is exact, not just
        // shaped-like-a-date: `lastNDays(7)`'s to_date is the frozen "today".
        expect(urls[0]).toContain("from_date=2026-08-05");
        expect(urls[0]).toContain("to_date=2026-08-10");
      } finally {
        vi.useRealTimers();
      }
    });
  });

  // ---------------------------------------------------------------------
  // CORRECTION 2 — the 31-day cap and inverted ranges, guarded CLIENT-SIDE.
  // ---------------------------------------------------------------------

  describe("range validation", () => {
    /**
     * `audit.py::_descending_dates` rejects `to_date < from_date` with 422
     * `invalid_date_range`. Firing it anyway and rendering the server's refusal
     * costs a round trip to tell the user something the client already knows.
     *
     * The DISCRIMINATING assertion is `urls.length === 0`: a render-only guard
     * still issues the doomed request and would pass a message-only assertion,
     * because MSW's 422 also puts an error on screen.
     */
    it("refuses an inverted range without querying", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-08-09&to_date=2026-08-01" });
      const message = await screen.findByTestId("audit-range-invalid");
      expect(message).toHaveTextContent(/before|precede|after/i);
      expect(urls.length).toBe(0);
    });

    /**
     * `span = (end - start).days + 1`, rejected when `span > 31` — so the span
     * is INCLUSIVE OF BOTH ENDS. A guard written as `diff > 31` instead of
     * `diff + 1 > 31` is off by one, which is why the two tests below sit on
     * either side of the boundary rather than testing some wildly wide range.
     */
    it("allows a range spanning exactly 31 inclusive days", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-01-01&to_date=2026-01-31" });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(screen.queryByTestId("audit-range-invalid")).not.toBeInTheDocument();
    });

    it("refuses a range spanning 32 inclusive days without querying", async () => {
      asAdmin();
      const urls = captureUrls();
      // One day wider than the test above: 32 inclusive days.
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-01-01&to_date=2026-02-01" });
      const message = await screen.findByTestId("audit-range-invalid");
      expect(message).toHaveTextContent(/31 days/i);
      expect(urls.length).toBe(0);
    });

    /** The controls stay usable so the user can correct the range in place. */
    it("keeps the date controls interactive while the range is invalid", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: "/audit?from_date=2026-08-09&to_date=2026-08-01" });
      await screen.findByTestId("audit-range-invalid");
      expect(screen.getByLabelText<HTMLInputElement>("From")).toBeEnabled();
      expect(screen.getByLabelText<HTMLInputElement>("To")).toBeEnabled();
    });

    it("queries again once the range is corrected", async () => {
      asAdmin();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      vi.setSystemTime(new Date("2026-08-10T09:30:00Z"));
      try {
        const urls = captureUrls();
        renderApp(<AuditPage />, { route: "/audit?from_date=2026-08-09&to_date=2026-08-01" });
        await screen.findByTestId("audit-range-invalid");
        expect(urls.length).toBe(0);

        // Widen `to` past `from` in one change — the range becomes legal and
        // the page queries.
        const to = screen.getByLabelText<HTMLInputElement>("To");
        fireEvent.change(to, { target: { value: "2026-08-11" } });

        await waitFor(() => expect(urls.length).toBeGreaterThan(0));
        const params = new URLSearchParams(urls[urls.length - 1]);
        expect(params.get("from_date")).toBe("2026-08-09");
        expect(params.get("to_date")).toBe("2026-08-11");
        // ...and the refusal is gone.
        await waitFor(() =>
          expect(screen.queryByTestId("audit-range-invalid")).not.toBeInTheDocument(),
        );
      } finally {
        vi.useRealTimers();
      }
    });
  });

  // ---------------------------------------------------------------------
  // Table structure and row rendering.
  // ---------------------------------------------------------------------

  describe("table", () => {
    it("renders a semantic table with the audit columns", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      for (const header of ["Time", "Action", "Actor", "Provider", "Request"]) {
        expect(
          within(table).getByRole("columnheader", { name: new RegExp(header, "i") }),
        ).toBeInTheDocument();
      }
    });

    it("uses a real table element, never a div grid", async () => {
      asAdmin();
      const { container } = renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("table", { name: /audit log/i });
      expect(container.querySelector("table")).not.toBeNull();
      expect(container.querySelector('[role="grid"]')).toBeNull();
      for (const th of container.querySelectorAll("thead th")) {
        expect(th.getAttribute("scope")).toBe("col");
      }
    });

    it("renders exactly one h1", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("table", { name: /audit log/i });
      expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    });

    // Brief assertion 2 — humanised via the SINGLE definition in AuditTimeline.
    it("renders humanized actions rather than raw wire values", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const table = within(await screen.findByRole("table", { name: /audit log/i }));
      expect(table.getByText("Request created")).toBeInTheDocument();
      expect(table.getByText("Request approved")).toBeInTheDocument();
      expect(table.getByText("Grant created")).toBeInTheDocument();
      expect(table.getByText("Sync completed")).toBeInTheDocument();
      expect(table.queryByText("request.created")).not.toBeInTheDocument();
      expect(table.queryByText("sync.completed")).not.toBeInTheDocument();
    });

    // Brief assertion 3.
    it("renders timestamps in the viewer's locale, never a raw ISO string", async () => {
      asAdmin();
      const { container } = renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("table", { name: /audit log/i });
      // No raw ISO instant ANYWHERE, including attributes — so no
      // <time dateTime={iso}>. The date INPUTS hold bare YYYY-MM-DD day
      // strings, which deliberately do not match this pattern.
      expect(container.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
      expect(screen.getAllByText(/Aug 07, 2026/).length).toBeGreaterThan(0);
    });

    // Brief assertion 4.
    it("badges a system actor and leaves a plain user unbadged", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({
            items: [
              event({ event_id: "e-sys", actor: "system", actor_type: "system" }),
              event({ event_id: "e-user", actor: "alex.lee@example.org", actor_type: "user" }),
            ],
            next_token: null,
          }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      const badges = within(table).getAllByTestId("actor-type-badge");
      // Exactly ONE badge: `user` is the overwhelming default and labelling
      // every human event "User" buries the two cases that matter.
      expect(badges).toHaveLength(1);
      expect(badges[0]).toHaveTextContent("System");
    });

    it("badges an api_key actor", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({
            items: [event({ event_id: "e-key", actor: "ci-bot", actor_type: "api_key" })],
            next_token: null,
          }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      expect(within(table).getByTestId("actor-type-badge")).toHaveTextContent("API key");
    });

    // Brief assertion 9 — both directions.
    it("links a non-null request_id to its detail page", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      const link = within(table).getAllByRole("link", { name: "r-1002" })[0];
      expect(link).toHaveAttribute("href", "/requests/r-1002");
    });

    it("renders a null request_id as an em dash with no link", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({
            items: [
              event({
                event_id: "e-sync",
                action: "sync.completed",
                provider: null,
                request_id: null,
              }),
            ],
            next_token: null,
          }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      // The POSITIVE state: a dash is rendered where the link would be.
      expect(within(table).getAllByText("—").length).toBeGreaterThan(0);
      expect(within(table).queryByRole("link")).not.toBeInTheDocument();
      expect(within(table).queryByText("null")).not.toBeInTheDocument();
    });

    it("renders a null provider as a dash, never the string 'null'", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      // e-5 (sync.completed) carries provider: null and request_id: null.
      expect(within(table).getByText("Sync completed")).toBeInTheDocument();
      expect(within(table).queryByText("null")).not.toBeInTheDocument();
    });

    /**
     * Ordering is PER-PAGE, not global (audit.py: each partition is read
     * oldest-first and only the current page is sorted). The page renders rows
     * in the order the API returned them — a client-side sort would present an
     * interleaved multi-page sequence as a globally ordered stream, which it
     * provably is not.
     */
    it("renders rows in API order without client-side sorting", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({
            items: [
              event({ event_id: "e-a", action: "grant.revoked", timestamp: "2026-08-07T10:00:00+00:00" }),
              event({ event_id: "e-b", action: "grant.expired", timestamp: "2026-08-07T13:00:00+00:00" }),
            ],
            next_token: null,
          }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      const table = await screen.findByRole("table", { name: /audit log/i });
      const rows = within(table).getAllByRole("row").slice(1); // drop the header
      // The API returned the 10:00 row first even though it is OLDER. Sorting
      // here would flip these two and mislead about the stream's real order.
      expect(rows[0]).toHaveTextContent("Grant revoked");
      expect(rows[1]).toHaveTextContent("Grant expired");
    });
  });

  // ---------------------------------------------------------------------
  // Filters. Every one is validated against the SHIPPED vocabulary before it
  // reaches the wire — an unknown `action`/`actor_type` is 422 `invalid_filter`.
  // ---------------------------------------------------------------------

  describe("filters", () => {
    // Brief assertion 5.
    it("sends the chosen action as a query param", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: ROUTE });
      await waitFor(() => expect(urls.length).toBe(1));
      await userEvent.selectOptions(screen.getByLabelText("Action"), "grant.revoked");
      await waitFor(() => expect(urls.some((u) => u.includes("action=grant.revoked"))).toBe(true));
    });

    /**
     * The select must offer EXACTLY the actions of
     * `src/core/audit.py::ACTIONS`. An extra option is a guaranteed 422
     * `invalid_filter`; a missing one makes real events unfilterable.
     */
    it("offers exactly the shipped actions", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const select = await screen.findByLabelText<HTMLSelectElement>("Action");
      const values = Array.from(select.options)
        .map((o) => o.value)
        .filter(Boolean); // drop the "All" placeholder
      expect(values).toEqual([
        "request.created",
        "request.create_failed",
        "request.duplicate_refused",
        "request.eligibility_denied",
        "request.replaced",
        "request.approved",
        "request.approve_failed",
        "request.approve_blocked",
        "request.auto_approved",
        "request.denied",
        "request.deny_failed",
        "grant.created",
        "grant.revoked",
        "grant.revoke_failed",
        "grant.expired",
        "grant.expire_failed",
        "agent.request.created",
        "agent.request.create_failed",
        "agent.request.deduped",
        "agent.request.rate_limited",
        "agent.request.rate_limit_degraded",
        "agent.request.timeout",
        "agent.owner.approved",
        "agent.owner.denied",
        "agent.admin.approved",
        "agent.admin.denied",
        "sync.requested",
        "sync.completed",
        "sync.failed",
        "sandbox.lease_requested",
        "sandbox.lease_refused",
        "sandbox.lease_activated",
        "sandbox.lease_extension_requested",
        "sandbox.lease_extended",
        "sandbox.lease_extend_failed",
        "sandbox.lease_frozen",
        "sandbox.lease_unfrozen",
        "sandbox.lease_ended",
        "sandbox.lease_failed",
        "sandbox.grants_swept",
        "sandbox.grant_retired_local",
        "sandbox.stale_processing_failed",
        "sandbox.lease_operator_resolved",
        "config.identity_changed",
        "config.auto_approve_changed",
        "console_roles.updated",
        "api_key.created",
        "api_key.revoked",
        "ruleset.updated",
        "policy.created",
        "policy.updated",
        "policy.deleted",
        "workflow.created",
        "workflow.updated",
        "workflow.deleted",
        "scim.user_provisioned",
        "scim.user_updated",
        "scim.user_deactivated",
        "scim.user_deleted",
        "scim.group_created",
        "scim.group_updated",
        "scim.group_member_added",
        "scim.group_member_removed",
        "scim.group_deleted",
        "scim.token_created",
        "scim.token_revoked",
      ]);
    });

    it("labels the action options in human words, not wire values", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const select = await screen.findByLabelText<HTMLSelectElement>("Action");
      const labels = Array.from(select.options).map((o) => o.textContent);
      expect(labels).toContain("Request auto approved");
      expect(labels).toContain("Grant revoked");
      expect(labels.some((l) => l?.includes("."))).toBe(false);
    });

    /**
     * METHODOLOGICAL RULE 2 — the hostile value must actually be in the URL.
     * A test rendering `/audit` and asserting the absence of `action=bogus`
     * passes trivially and proves nothing.
     */
    it("drops an action outside the shipped vocabulary", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: `/audit?${RANGE}&action=request.exploded` });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).not.toContain("action=");
      // POSITIVE: the query still went out, correctly, with its required range.
      expect(urls[0]).toContain("from_date=2026-08-01");
    });

    it("forwards a sandbox lease action from the URL", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: `/audit?${RANGE}&action=sandbox.lease_ended` });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).toContain("action=sandbox.lease_ended");
    });

    // Brief assertion 6.
    it("debounces the Actor filter into a single actor= request", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: ROUTE });
      await waitFor(() => expect(urls.length).toBe(1));
      await userEvent.type(screen.getByLabelText("Actor"), "admin");
      await waitFor(() => expect(urls.some((u) => u.includes("actor=admin"))).toBe(true), {
        timeout: 2000,
      });
      expect(urls.filter((u) => u.includes("actor=")).length).toBe(1);
    });

    it("seeds the actor filter from the URL on mount", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: `/audit?${RANGE}&actor=admin` });
      await waitFor(() =>
        expect(screen.getByLabelText<HTMLInputElement>("Actor").value).toBe("admin"),
      );
    });

    // Brief assertion 7.
    it("sends the chosen provider as a query param", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: ROUTE });
      await waitFor(() => expect(urls.length).toBe(1));
      await userEvent.selectOptions(screen.getByLabelText("Provider"), "aws");
      await waitFor(() => expect(urls.some((u) => u.includes("provider=aws"))).toBe(true));
    });

    it("drops a provider outside the shipped vocabulary", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: `/audit?${RANGE}&provider=gcp` });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).not.toContain("provider=gcp");
      expect(urls[0]).toContain("from_date=2026-08-01");
    });

    /**
     * `actor_type` IS a shipped filter (the brief omits it). Offering it means
     * validating it exactly like `action`: `ACTOR_TYPES` is exactly
     * `user, system, api_key` and anything else is 422 `invalid_filter`.
     */
    it("sends the chosen actor type as a query param", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: ROUTE });
      await waitFor(() => expect(urls.length).toBe(1));
      await userEvent.selectOptions(screen.getByLabelText("Actor type"), "system");
      await waitFor(() => expect(urls.some((u) => u.includes("actor_type=system"))).toBe(true));
    });

    it("offers exactly the five shipped actor types", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      const select = await screen.findByLabelText<HTMLSelectElement>("Actor type");
      const values = Array.from(select.options)
        .map((o) => o.value)
        .filter(Boolean);
      expect(values).toEqual(["user", "system", "api_key", "scim", "oauth_user"]);
    });

    it("drops an actor type outside the shipped vocabulary", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, { route: `/audit?${RANGE}&actor_type=robot` });
      await waitFor(() => expect(urls.length).toBe(1));
      expect(urls[0]).not.toContain("actor_type=");
      expect(urls[0]).toContain("from_date=2026-08-01");
    });

    /**
     * Clearing must NOT clear the dates: they are REQUIRED, so a rangeless
     * query is a guaranteed 422. Clear resets the optional filters and leaves a
     * valid range standing.
     */
    it("clears the optional filters but keeps a valid required range", async () => {
      asAdmin();
      const urls = captureUrls();
      renderApp(<AuditPage />, {
        route: `/audit?${RANGE}&actor=admin&action=grant.revoked&provider=aws`,
      });
      await waitFor(() => expect(urls.length).toBe(1));
      await userEvent.click(screen.getByRole("button", { name: /clear filters/i }));

      await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Actor").value).toBe(""));
      expect(screen.getByLabelText<HTMLSelectElement>("Action").value).toBe("");
      expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).toBe("");

      await waitFor(() => expect(urls.length).toBeGreaterThan(1));
      const last = urls[urls.length - 1];
      expect(last).toMatch(/from_date=\d{4}-\d{2}-\d{2}/);
      expect(last).toMatch(/to_date=\d{4}-\d{2}-\d{2}/);
      expect(last).not.toContain("actor=");
      expect(last).not.toContain("action=");
    });

    /**
     * §7b — a `next_token` is bound to the filter set that minted it; replaying
     * one after any filter change is 400 `invalid_next_token`.
     */
    it("restarts pagination from a clean token when a filter changes", async () => {
      asAdmin();
      const urls = captureUrls({ items: [], next_token: "tok-1" });
      renderApp(<AuditPage />, { route: ROUTE });
      await waitFor(() => expect(urls.length).toBe(1));

      await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
      await waitFor(() => expect(urls.some((u) => u.includes("next_token=tok-1"))).toBe(true));

      await userEvent.selectOptions(screen.getByLabelText("Provider"), "tencent");
      await waitFor(() => expect(urls.some((u) => u.includes("provider=tencent"))).toBe(true));

      const afterChange = urls.filter((u) => u.includes("provider=tencent"));
      expect(afterChange[0]).not.toContain("next_token");
    });
  });

  // ---------------------------------------------------------------------
  // Pagination and emptiness — reconciliation §7, the highest-risk divergence.
  // ---------------------------------------------------------------------

  describe("pagination", () => {
    // Brief assertion 10 — the TERMINAL empty state only.
    it("shows the terminal empty state when the range really holds nothing", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({ items: [], next_token: null }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      expect(await screen.findByTestId("empty-terminal")).toBeInTheDocument();
      expect(screen.queryByTestId("empty-more-pages")).not.toBeInTheDocument();
      expect(screen.getByText(/no audit events in this range/i)).toBeInTheDocument();
    });

    /**
     * `{items: [], next_token: "t"}` is NORMAL: the router post-filters each
     * date partition after reading it, so an empty page with a live token means
     * "nothing matched on THIS page, more pages follow".
     */
    it("still renders Load more for an empty page carrying a live next_token", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({ items: [], next_token: "page-2" }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      expect(await screen.findByRole("button", { name: /load more/i })).toBeInTheDocument();
    });

    it("does not claim the range is empty while a page carries a token", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json({ items: [], next_token: "page-2" }),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("button", { name: /load more/i });
      // METHODOLOGICAL RULE 1: assert the POSITIVE state with a throw-on-absence
      // query. Absence of the terminal copy alone would also be satisfied by a
      // still-loading page or a typo'd testid.
      expect(screen.getByTestId("empty-more-pages")).toBeInTheDocument();
      expect(screen.queryByTestId("empty-terminal")).not.toBeInTheDocument();
    });

    it("finds rows by paging past an empty page with a live token", async () => {
      asAdmin();
      let call = 0;
      server.use(
        http.get(`${API_BASE}/v1/audit`, () => {
          call += 1;
          if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
          return HttpResponse.json({
            items: [event({ event_id: "e-late", action: "grant.expired" })],
            next_token: null,
          });
        }),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      await userEvent.click(await screen.findByRole("button", { name: /load more/i }));
      expect((await findTableBody()).getByText("Grant expired")).toBeInTheDocument();
    });

    // Brief assertion 12, the other direction.
    it("hides Load more once next_token is null", async () => {
      asAdmin();
      renderApp(<AuditPage />, { route: ROUTE });
      await screen.findByRole("table", { name: /audit log/i });
      expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument();
    });

    it("appends the next page rather than replacing the loaded rows", async () => {
      asAdmin();
      let call = 0;
      server.use(
        http.get(`${API_BASE}/v1/audit`, () => {
          call += 1;
          if (call === 1) {
            return HttpResponse.json({
              items: [event({ event_id: "e-p1", action: "grant.revoked" })],
              next_token: "page-2",
            });
          }
          return HttpResponse.json({
            items: [event({ event_id: "e-p2", action: "sync.failed" })],
            next_token: null,
          });
        }),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      expect((await findTableBody()).getByText("Grant revoked")).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: /load more/i }));
      await waitFor(async () =>
        expect((await findTableBody()).getByText("Sync failed")).toBeInTheDocument(),
      );
      // Page one's row is still standing beside page two's.
      expect((await findTableBody()).getByText("Grant revoked")).toBeInTheDocument();
    });
  });

  // ---------------------------------------------------------------------
  // Errors — the three-way split.
  // ---------------------------------------------------------------------

  describe("errors", () => {
    // Brief assertion 11.
    it("renders a 500 as an alert carrying the envelope message and request id", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
          HttpResponse.json(
            { code: "internal_error", message: "Audit query failed", request_id: "req-500" },
            { status: 500, headers: { "x-request-id": "req-500" } },
          ),
        ),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Audit query failed");
      expect(alert).toHaveTextContent("req-500");
      // An initial-load failure replaces the table entirely.
      expect(screen.queryByRole("table", { name: /audit log/i })).not.toBeInTheDocument();
    });

    /**
     * A failure fetching page N must not discard pages 1..N-1: `query.isError`
     * is true for ANY page's failure, so swapping the whole table for an
     * ErrorState would wipe rows already paged through on a transient 503.
     */
    it("keeps already-loaded rows when the NEXT page fails", async () => {
      asAdmin();
      let call = 0;
      server.use(
        http.get(`${API_BASE}/v1/audit`, () => {
          call += 1;
          if (call === 1) {
            return HttpResponse.json({
              items: [event({ event_id: "e-first", action: "grant.revoked" })],
              next_token: "page-2",
            });
          }
          return HttpResponse.json(
            { code: "transient", message: "Backend busy", request_id: "req-503" },
            { status: 503, headers: { "x-request-id": "req-503" } },
          );
        }),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      expect((await findTableBody()).getByText("Grant revoked")).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: /load more/i }));

      expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
      // ...without destroying what was already fetched.
      expect((await findTableBody()).getByText("Grant revoked")).toBeInTheDocument();
      expect(screen.getByRole("table", { name: /audit log/i })).toBeInTheDocument();
    });

    /**
     * The one case where gating Load more on `showErrorAlongside` alone is
     * wrong: an empty FIRST page with a live token whose next page fails leaves
     * `isEmpty` true, so the error takes the `showErrorInstead` door while
     * `hasMore` stays true. Hence the gate is `hasMore && !query.isError`.
     */
    it("offers only Try again, not Load more, when an empty first page's next page fails", async () => {
      asAdmin();
      let call = 0;
      server.use(
        http.get(`${API_BASE}/v1/audit`, () => {
          call += 1;
          if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
          return HttpResponse.json(
            { code: "transient", message: "Backend busy", request_id: "req-503" },
            { status: 503, headers: { "x-request-id": "req-503" } },
          );
        }),
      );
      renderApp(<AuditPage />, { route: ROUTE });
      await userEvent.click(await screen.findByRole("button", { name: /load more/i }));

      expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
      expect(screen.getByRole("button", { name: /try again/i })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /load more/i })).not.toBeInTheDocument();
    });

    /**
     * A 403 arriving from the SERVER despite an admin `me` (privileges revoked
     * mid-session, or a stale identity cache) must still surface the envelope
     * message rather than the client-side refusal copy.
     */
    it("surfaces a server 403 with its own envelope message", async () => {
      asAdmin();
      server.use(
        http.get(`${API_BASE}/v1/audit`, () =>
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
      renderApp(<AuditPage />, { route: ROUTE });
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Administrator privileges are required");
      expect(alert).toHaveTextContent("req-403");
    });
  });

  // ---------------------------------------------------------------------
  // READ-ONLY — Phase 3b renders no action control anywhere.
  // ---------------------------------------------------------------------

  /**
   * The element set and name sources this guard depends on now live in
   * src/test/readOnly.ts and are shared with Explorer, Requests and Home —
   * Task 12 promoted them so the two evasions proven here (`<div role=button>`
   * and `<input type=submit>`) are closed on every page, not just this one.
   *
   * Only the ALLOWLIST stays local: each page's legitimate affordances differ.
   * Audit's are the filter bar's Clear filters plus the pagination and error
   * controls. `href` is tightened from the shared default (any internal path)
   * to Audit's own vocabulary — this page links only to request detail pages.
   */
  const ALLOWED_CONTROLS = [
    /^Download aggregate CSV$/,
    /^clear filters$/i,
    /^load more$/i,
    /^loading…$/i,
    /^try again$/i,
    // Request-id links in the Request column. Named by the id alone, so the
    // pattern is the id SHAPE — a link named "Revoke" pointing at a legitimate
    // /requests/ href does not match this and is rejected.
    /^r-\w+$/i,
  ];
  const AUDIT_HREF = /^\/requests\//;

  function expectOnlyReadOnlyControls(container: HTMLElement, { expectAny = true } = {}) {
    expectOnlyReadOnly(container, {
      allow: ALLOWED_CONTROLS,
      expectAny,
      allowedHref: AUDIT_HREF,
    });
  }

  /**
   * Phase 3b is READ-ONLY end to end.
   *
   * This CANNOT be a blanket word ban the way the Explorer's is: "Grant
   * revoked" and "Request approved" are members of the shipped ACTION
   * vocabulary and appear legitimately both as row text and as `<option>`
   * labels in the Action filter. Banning the words would forbid the page's
   * actual subject matter.
   *
   * So the guard enumerates CONTROLS THAT ACT and requires each to be a known
   * read-only affordance. Versus the word ban this is stronger on unlisted and
   * icon-only copy (it catches a "Terminate" button nobody thought to ban) and
   * it is NOT strictly stronger — it says nothing about non-interactive text.
   * The element set and name sources above are what keep it from being weaker
   * on non-`<button>` controls.
   */
  it("renders only read-only controls in the admin table state", async () => {
    asAdmin();
    const { container } = renderApp(<AuditPage />, { route: ROUTE });
    // Scoped to THIS render's container: `screen` is document-scoped, so a
    // document-wide find could resolve against another render's table.
    await within(container).findByRole("table", { name: /audit log/i });
    expectOnlyReadOnlyControls(container);
  });

  /**
   * The guard above visits ONE state. A control that only appears in another
   * would never be seen — and the refused state is the highest-value one, since
   * it is what a non-admin actually gets.
   */
  it("renders only read-only controls in the non-admin refused state", async () => {
    const { container } = renderApp(<AuditPage />, { route: ROUTE });
    await within(container).findByTestId("audit-not-admin");
    // The filter bar still renders here, so Clear filters is present — the
    // enumeration is non-empty and the assertion is not vacuous.
    expectOnlyReadOnlyControls(container);
  });

  it("renders only read-only controls in the error state", async () => {
    asAdmin();
    server.use(
      http.get(`${API_BASE}/v1/audit`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Audit query failed", request_id: "req-500" },
          { status: 500, headers: { "x-request-id": "req-500" } },
        ),
      ),
    );
    const { container } = renderApp(<AuditPage />, { route: ROUTE });
    await within(container).findByRole("alert");
    expectOnlyReadOnlyControls(container);
  });

  it("renders only read-only controls in the terminal empty state", async () => {
    asAdmin();
    server.use(
      http.get(`${API_BASE}/v1/audit`, () => HttpResponse.json({ items: [], next_token: null })),
    );
    const { container } = renderApp(<AuditPage />, { route: ROUTE });
    await within(container).findByTestId("empty-terminal");
    expectOnlyReadOnlyControls(container);
  });

  /**
   * THE GUARD'S OWN DISCRIMINATING POWER.
   *
   * A guard that never rejects anything passes every page forever. These render
   * deliberate offenders in a throwaway wrapper and assert the predicate
   * REJECTS them — so the assertion is about the guard, not about the page, and
   * it fails if someone narrows the element set or the name sources later.
   *
   * The first two shapes below were both proven to slip through the original
   * `container.querySelectorAll("button")` version of this test.
   */
  describe("the read-only guard itself", () => {
    it.each([
      ["a native button", <button key="a">Revoke</button>],
      ["an icon-only button", <button key="b" aria-label="Revoke">×</button>],
      ["a div with role=button", <div key="c" role="button">Revoke</div>],
      ["a submit input", <input key="d" type="submit" value="Revoke" readOnly />],
      ["a button input", <input key="e" type="button" value="Approve" readOnly />],
      ["an unlisted action verb", <button key="f">Terminate session</button>],
    ])("rejects %s", (_label, offender) => {
      const { container } = renderApp(<div>{offender}</div>, { route: ROUTE });
      expect(() => expectOnlyReadOnlyControls(container)).toThrow();
    });

    it("accepts the page's real read-only affordances", () => {
      const { container } = renderApp(
        <div>
          <button>Clear filters</button>
          <button>Load more</button>
          <button>Try again</button>
        </div>,
        { route: ROUTE },
      );
      expect(() => expectOnlyReadOnlyControls(container)).not.toThrow();
    });
  });
});

it("reports approval time only for the events inside the current audit filters", async () => {
  asAdmin();
  renderApp(<AuditPage />, { route: ROUTE });
  const summary = await screen.findByRole("region", { name: "Approval latency" });
  expect(summary).toHaveTextContent("Median time to approval300 s");
  expect(summary).toHaveTextContent("Valid pairs1");
  await userEvent.selectOptions(screen.getByLabelText("Action"), "request.approved");
  const filtered = await screen.findByRole("region", { name: "Approval latency" });
  expect(filtered).toHaveTextContent("Median time to approvalUnavailable");
  expect(filtered).toHaveTextContent("Valid pairs0");
});

describe("AuditPage as a view-only role holder", () => {
  function recordUrls(): string[] {
    const urls: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      urls.push(url.pathname + url.search);
    });
    return urls;
  }
  afterEach(() => server.events.removeAllListeners());

  it("loads the log and the full provider list with the audit area", async () => {
    setMockIdentity(meWithPermissions({ audit: "read" }));
    const urls = recordUrls();
    renderApp(<AuditPage />, { route: ROUTE });

    const body = await findTableBody();
    expect(body.getAllByRole("row")).toHaveLength(5);
    expect(urls).toContain("/v1/providers?scope=all");
    expect(screen.queryByTestId("audit-not-admin")).not.toBeInTheDocument();
  });

  it("refuses without the audit area and asks for nothing it cannot have", async () => {
    setMockIdentity(meWithPermissions({ workflows: "read", requests: "read", rules: "edit" }));
    const urls = recordUrls();
    renderApp(<AuditPage />, { route: ROUTE });

    const refusal = await screen.findByTestId("audit-not-admin");
    expect(refusal).toHaveTextContent(/audit log view/i);
    expect(refusal).toHaveTextContent(/an administrator can grant it/i);
    expect(refusal).not.toHaveTextContent(/only available to administrators|administrator access is required/i);
    expect(urls.filter((u) => u.startsWith("/v1/audit"))).toEqual([]);
    expect(urls).not.toContain("/v1/providers?scope=all");
  });
});

describe("AuditPage request ids", () => {
  it("are plain text for a viewer who cannot see everyone's requests", async () => {
    setMockIdentity(meWithPermissions({ audit: "read" }));
    renderApp(<AuditPage />, { route: ROUTE });

    const body = await findTableBody();
    expect(body.getAllByText("r-1002")).toHaveLength(3);
    expect(body.queryAllByRole("link")).toEqual([]);
  });

  it("stay links for a requests viewer", async () => {
    setMockIdentity(meWithPermissions({ audit: "read", requests: "read" }));
    renderApp(<AuditPage />, { route: ROUTE });

    const body = await findTableBody();
    expect(body.getAllByRole("link", { name: "r-1002" })[0]).toHaveAttribute(
      "href",
      "/requests/r-1002",
    );
  });
});

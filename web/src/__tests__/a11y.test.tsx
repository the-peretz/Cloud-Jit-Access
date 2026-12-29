// web/src/__tests__/a11y.test.tsx
//
// A STANDING GATE for the accessibility invariants every page must hold.
//
// These are asserted against the REAL pages rendered through `renderApp`
// against MSW — not against fixtures or shallow renders — because the failures
// they catch (a heading that vanished on a branch, a table that regressed to a
// div grid, an aria-controls pointing at nothing) only exist in the composed,
// data-loaded DOM.
//
// IF AN ASSERTION HERE FAILS, FIX THE PAGE, NEVER THE ASSERTION.
// Every query below is CONTAINER-SCOPED via `within(container)`, never via the
// document-wide `screen`: these cases run in it.each loops and a document-wide
// query would happily resolve against a previous iteration's DOM.
import { waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Routes, Route, Navigate } from "react-router";
import { http, HttpResponse, delay } from "msw";
import { renderApp } from "../test/render";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER, ME_ADMIN_SANDBOX, ME_USER_SANDBOX } from "../mocks/data";
import { AppShell } from "../components/layout/AppShell";
import { HomePage } from "../pages/HomePage";
import { RequestsPage } from "../pages/RequestsPage";
import { ExplorerPage } from "../pages/ExplorerPage";
import { AuditPage } from "../pages/AuditPage";
import { SettingsPage } from "../pages/Settings";
import { McpPage } from "../pages/McpPage";
import { RequestDetailPage } from "../pages/RequestDetailPage";
import { RequestSandboxPage } from "../features/sandbox/pages/RequestSandboxPage";
import { MySandboxPage } from "../features/sandbox/pages/MySandboxPage";
import { AdminSandboxesPage } from "../features/sandbox/pages/AdminSandboxesPage";

// MSW is not started globally (src/test/setup.ts is jest-dom + cleanup only),
// so this suite stands up its own server — see task-6-report concern 1.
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
 * `/v1/audit` is gated and requires an explicit inclusive range.
 *
 * The range is PINNED rather than defaulted: the default `lastNDays(7)` is
 * computed from the real clock, so a window covering the fixtures today becomes
 * an empty one next week and every table assertion below would rot into
 * asserting against an empty state — which is exactly the silent-vacuity
 * failure this suite exists to prevent.
 */
const AUDIT_RANGE = "from_date=2026-08-01&to_date=2026-08-09";
const AUDIT_ROUTE = `/audit?${AUDIT_RANGE}`;

/**
 * Put an ENDED request on page one of `/v1/requests`.
 *
 * Home splits that endpoint into two sections; the default fixture set has its
 * only ended row (r-1004, expired) on page THREE, so the "Recently ended"
 * section renders a not-terminal empty state on first paint and no `<table>`
 * exists to assert on. This is the same override HomePage.test.tsx uses.
 */
function serveEndedOnPageOne() {
  server.use(
    http.get(`${API_BASE}/v1/requests`, () =>
      HttpResponse.json({
        items: [
          {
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
          },
        ],
        next_token: null,
      }),
    ),
  );
}

/**
 * Render each page in the state where its data is actually on screen.
 *
 * Audit is rendered AS AN ADMIN. A non-admin sees a refusal panel, not a table,
 * and a "no violations" sweep over the refusal would pass while proving nothing
 * about the page's real structure. Every Audit case below also asserts the
 * refusal is absent, so the admin switch cannot silently stop working.
 */
/**
 * NOTE FOR MERGES: each page's `filterLabels` is the ADMIN field set. The
 * Requester/User filter needs to see all rows (`requester=` is honored for
 * admins and `requests` viewers, discarded otherwise), so the label test below calls
 * `setMockIdentity(ME_ADMIN)` before rendering. If you edit these lists and
 * the count assertion `controls.length === filterLabels.length` starts
 * failing, check the identity the test renders under before assuming the
 * page regressed.
 */
const PAGES = [
  {
    name: "Home",
    render: () => {
      // Home's "Recently ended" section is legitimately EMPTY on first paint
      // against the default fixtures — the one ended request (r-1004) lives on
      // page 3, so the section renders an empty state rather than a table until
      // two Load mores. Seeding it on page one is what makes the second table
      // exist to be asserted on, instead of weakening the count to 1.
      serveEndedOnPageOne();
      return renderApp(<HomePage />, { route: "/" });
    },
    ready: (c: HTMLElement) =>
      within(c).findByRole("table", { name: /recently ended/i }),
    /** Home has no filter bar — it renders the signed-in user's own access. */
    filterLabels: [] as string[],
    tableCount: 2,
  },
  {
    name: "Requests",
    render: () => renderApp(<RequestsPage />, { route: "/requests" }),
    ready: (c: HTMLElement) => within(c).findByRole("table", { name: /access requests/i }),
    filterLabels: ["Status", "Provider", "Requester", "Account ID", "From", "To"],
    tableCount: 1,
  },
  {
    name: "Explorer",
    render: () => renderApp(<ExplorerPage />, { route: "/explorer" }),
    ready: (c: HTMLElement) => within(c).findByRole("table", { name: /active grants/i }),
    filterLabels: ["Provider", "User", "Account ID"],
    tableCount: 1,
  },
  {
    name: "Audit",
    render: () => {
      setMockIdentity(ME_ADMIN);
      return renderApp(<AuditPage />, { route: AUDIT_ROUTE });
    },
    ready: (c: HTMLElement) => within(c).findByRole("table", { name: /audit log/i }),
    filterLabels: ["From", "To", "Actor", "Action", "Actor type", "Provider"],
    tableCount: 1,
  },
  {
    name: "Settings",
    render: () => {
      // Admin-only, same posture as Audit — GET /v1/api-keys 403s anyone
      // else (routers/api_keys.py's _require_human_admin).
      setMockIdentity(ME_ADMIN);
      return renderApp(<SettingsPage />, { route: "/settings" });
    },
    /**
     * Waits for ALL FOUR tables, not just the first.
     *
     * The three queries backing them (`api-keys`, `rules`, `scim-tokens`)
     * fire in parallel on mount and resolve in no guaranteed order, while
     * `tableCount` is asserted immediately after this gate returns. Gating on
     * the api-keys table alone made a COUNT assertion depend on which request
     * happened to land first — it passed in practice, but that is timing, not
     * a guarantee, and an intermittent failure here would surface as a
     * mystery on a deploy pre-flight rather than as the race it is.
     */
    ready: (c: HTMLElement) =>
      Promise.all([
        within(c).findByRole("table", { name: /api keys/i }),
        within(c).findByRole("table", { name: /access rules/i }),
        within(c).findByRole("table", { name: /scim tokens/i }),
        within(c).findByRole("table", { name: /console roles/i }),
      ]),
    /** No filter bar — the page is flat tables plus per-section actions. */
    filterLabels: [] as string[],
    /**
     * Four as of console roles (the admin-only Roles table). Three as of Phase 6 Task 16 (Task 10 replaced the middle table with the
     * ordered access-rules console, keeping the count at three): API keys,
     * access rules, SCIM tokens. Each brings its own <caption> and scoped
     * column headers, which the loop below checks per table — the count is
     * the liveness pin, so a new section table must be added here
     * consciously rather than slipping in unchecked.
     */
    tableCount: 4,
  },
  {
    name: "MCP",
    /**
     * The only STATIC entry in this list: no request, so nothing to seed and no
     * identity to set — every other page here is gated on data arriving. It
     * still belongs, because its tools table is a real data table subject to
     * the same caption / th[scope=col] rules, and its `<h2>` sections are
     * exactly where a stray second `<h1>` would go unnoticed.
     */
    render: () => renderApp(<McpPage />, { route: "/mcp" }),
    ready: (c: HTMLElement) => within(c).findByRole("table", { name: /tools/i }),
    /** No filter bar — static documentation. */
    filterLabels: [] as string[],
    tableCount: 1,
  },
] as const;

/**
 * RequestDetail is covered SEPARATELY from `PAGES`, for two reasons.
 *
 * It reads `:id` from the route, so it needs a route-mounted render rather than
 * the bare `renderApp(<Page />)` the other four use. And it renders no data
 * table, so the table/caption/th[scope] assertions do not apply — folding it
 * into `PAGES` would mean weakening those assertions for the other four to
 * accommodate a page that legitimately has none.
 *
 * Only the single-`<h1>` invariant is at stake here, and `RequestDetailPage.tsx`
 * claims it on EVERY branch, so all three branches are enforced below: a second
 * `<h1>` added to any of them must fail. Before this block existed, injecting a
 * second `<h1>` into that page left this whole suite green.
 */
const DETAIL_BRANCHES = [
  {
    name: "loaded",
    arrange: () => {},
    // The loaded branch's h1 carries the request id.
    ready: (c: HTMLElement) =>
      within(c).findByRole("heading", { level: 1, name: /r-1002/ }),
  },
  {
    name: "loading",
    // Hold the response open so the busy branch is the one under assertion.
    arrange: () =>
      server.use(
        http.get(`${API_BASE}/v1/requests/:id`, async () => {
          await delay("infinite");
          return HttpResponse.json({});
        }),
      ),
    ready: (c: HTMLElement) => within(c).findByRole("heading", { level: 1 }),
  },
  {
    name: "not-found",
    arrange: () =>
      server.use(
        http.get(`${API_BASE}/v1/requests/:id`, () =>
          HttpResponse.json(
            { code: "not_found", message: "Request not found", request_id: "req-a11y" },
            { status: 404 },
          ),
        ),
      ),
    ready: (c: HTMLElement) => within(c).findByRole("alert"),
  },
] as const;

function renderDetail() {
  return renderApp(
    <Routes>
      <Route path="/requests/:id" element={<RequestDetailPage />} />
    </Routes>,
    { route: "/requests/r-1002" },
  );
}

describe("accessibility invariants", () => {
  // --- Brief assertion 1: exactly one h1 per page -------------------------
  describe("exactly one h1", () => {
    it.each(PAGES.map((p) => [p.name, p] as const))("%s renders exactly one h1", async (_n, page) => {
      const { container } = page.render();
      await page.ready(container);
      expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
    });

    it.each(DETAIL_BRANCHES.map((b) => [b.name, b] as const))(
      "RequestDetail renders exactly one h1 on the %s branch",
      async (_n, branch) => {
        branch.arrange();
        const { container } = renderDetail();
        await branch.ready(container);
        expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
      },
    );
  });

  // --- Brief assertion 2: real tables, never div grids --------------------
  describe("semantic tables", () => {
    it.each(PAGES.map((p) => [p.name, p] as const))(
      "%s renders every data table as a real <table> with a caption and th[scope=col]",
      async (_n, page) => {
        const { container } = page.render();
        await page.ready(container);

        const tables = Array.from(container.querySelectorAll("table"));
        // NOT VACUOUS: a loop over zero tables is trivially true, so the count
        // is pinned per page. Home renders two (active access, recently ended).
        expect(tables).toHaveLength(page.tableCount);

        for (const table of tables) {
          const caption = table.querySelector("caption");
          expect(caption, "every data table needs a <caption>").not.toBeNull();
          expect(caption!.textContent?.trim()).toBeTruthy();

          const colHeaders = table.querySelectorAll("th[scope='col']");
          expect(
            colHeaders.length,
            "every data table needs at least one th[scope=col]",
          ).toBeGreaterThan(0);

          // Every header cell is scoped — not merely at least one.
          for (const th of table.querySelectorAll("thead th")) {
            expect(th.getAttribute("scope")).toBe("col");
          }
        }

        // A div grid is the regression this exists to catch: it looks identical
        // and is unnavigable by a screen reader's table commands.
        expect(container.querySelectorAll('[role="grid"]').length).toBe(0);
      },
    );
  });

  // --- Brief assertion 3: every filter control has a label ----------------
  describe("labelled filter controls", () => {
    const WITH_FILTERS = PAGES.filter((p) => p.filterLabels.length > 0);

    it.each(WITH_FILTERS.map((p) => [p.name, p] as const))(
      "%s associates a label with every filter control",
      async (_n, page) => {
        // The enumerated `filterLabels` are the ADMIN field sets: the
        // Requester/User filter needs to see all rows, because `requester=` is
        // honored for admins and `requests` viewers and discarded otherwise
        // (pages/__tests__/requesterFilter.test.tsx). Rendering as an admin
        // keeps this asserting the WIDEST set of controls -- the strongest
        // version of "nothing labelled is left over" below -- rather than
        // silently testing one field fewer. Scoped to THIS test rather than a
        // describe-level hook: the sibling Home case renders a different row
        // set as an admin and would no longer find its "Recently ended" table.
        // The suite's afterEach restores ME_USER.
        setMockIdentity(ME_ADMIN);
        const { container } = page.render();
        await page.ready(container);

        for (const label of page.filterLabels) {
          // getByLabelText THROWS when the label is missing or unassociated —
          // this is a throw-on-absence query, not a soft check.
          const control = within(container).getByLabelText(label);
          expect(control).toBeInTheDocument();
          // An accessible name via a <label for> requires a real form control.
          expect(["INPUT", "SELECT", "TEXTAREA"]).toContain(control.tagName);
        }

        // Nothing labelled is left over: every form control the page renders is
        // one of the fields enumerated above, so a NEW unlabelled filter fails.
        const controls = container.querySelectorAll("input, select, textarea");
        expect(controls.length).toBe(page.filterLabels.length);
      },
    );

    /** Home genuinely has no filter bar; asserting one would be a false gate. */
    it("Home renders no filter controls at all", async () => {
      const page = PAGES[0];
      const { container } = page.render();
      await page.ready(container);
      expect(container.querySelectorAll("input, select, textarea").length).toBe(0);
    });
  });

  // --- Brief assertion 4: the row expander ------------------------------
  describe("row expander", () => {
    /**
     * `aria-expanded` alone is not enough: `aria-controls` must point at an id
     * that EXISTS once expanded. A dangling reference is worse than none — a
     * screen reader announces a relationship and then finds nothing to move to.
     */
    it("exposes aria-expanded and an aria-controls target that exists after expansion", async () => {
      const { container } = renderApp(<RequestsPage />, { route: "/requests" });
      await within(container).findByRole("table", { name: /access requests/i });

      const toggles = within(container).getAllByRole("button", { name: /show details/i });
      expect(toggles.length).toBeGreaterThan(0);
      const toggle = toggles[0];

      expect(toggle).toHaveAttribute("aria-expanded", "false");
      const controls = toggle.getAttribute("aria-controls");
      expect(controls).toBeTruthy();
      // Collapsed: the panel is genuinely absent, which is why the reference
      // must be re-checked AFTER expanding rather than only at mount.
      expect(container.querySelector(`#${CSS.escape(controls!)}`)).toBeNull();

      await userEvent.click(toggle);

      await waitFor(() => expect(toggle).toHaveAttribute("aria-expanded", "true"));
      const panel = container.querySelector(`#${CSS.escape(controls!)}`);
      expect(panel, `aria-controls="${controls}" points at no element`).not.toBeNull();
      expect(panel!.textContent?.trim()).toBeTruthy();
    });
  });

  // --- Brief assertion 5: AppShell skip link and focusable main -----------
  describe("AppShell", () => {
    /**
     * AppShell mounts an <Outlet>, so it is rendered through a route rather
     * than via renderApp's bare-node path — that is what makes `container` the
     * shell's own root and lets DOM ORDER be asserted meaningfully.
     *
     * It goes through `renderApp` and not a hand-rolled router: the Sidebar
     * calls `useMe()`, which throws `useApi must be used within ApiProvider`
     * without the full provider stack.
     */
    function renderShell() {
      return renderApp(
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/" element={<h1>Page</h1>} />
          </Route>
        </Routes>,
        { route: "/" },
      );
    }

    /**
     * The skip link must be the FIRST focusable element, or the first Tab lands
     * in the nav and the link it offers is unreachable — a skip link that
     * cannot be reached first is decoration.
     */
    it("renders the skip link first in DOM order", () => {
      const { container } = renderShell();
      // container.firstElementChild is the shell's flex wrapper; the skip link
      // is its first child, ahead of the sidebar and main.
      const shell = container.firstElementChild!;
      const skip = shell.firstElementChild!;
      expect(skip.tagName).toBe("A");
      expect(skip).toHaveTextContent(/skip to main content/i);

      // And it really is the first focusable element in the whole subtree.
      const focusable = container.querySelectorAll(
        "a[href], button, input, select, textarea, [tabindex]",
      );
      expect(focusable[0]).toBe(skip);
    });

    /**
     * The skip link's target must exist. A renamed `<main id>` leaves the link
     * pointing at nothing and it silently becomes a no-op.
     */
    it("points the skip link at an element that exists", () => {
      const { container } = renderShell();
      const skip = within(container).getByRole("link", { name: /skip to main content/i });
      const href = skip.getAttribute("href") ?? "";
      expect(href.startsWith("#")).toBe(true);
      const target = container.querySelector(`#${CSS.escape(href.slice(1))}`);
      expect(target, `skip link href="${href}" points at no element`).not.toBeNull();
      expect(target!.tagName).toBe("MAIN");
    });

    /**
     * `<main>` must be programmatically focusable (tabIndex -1) so the shell can
     * move focus there on client-side navigation — without it a keyboard user
     * stays parked on the nav link while the whole page changed underneath.
     */
    it("renders a focusable <main>", () => {
      const { container } = renderShell();
      const main = container.querySelector("main")!;
      expect(main).not.toBeNull();
      expect(main.getAttribute("tabindex")).toBe("-1");

      main.focus();
      expect(document.activeElement).toBe(main);
    });
  });

  // --- Sandbox routes: one h1 with the flag on, a redirect with it off ------
  // Kept out of `PAGES`: these placeholders carry no table, and the table
  // assertions there must not be weakened to admit them.
  describe("sandbox routes", () => {
    const SANDBOX_PAGES = [
      ["/sandbox/request", "Request a sandbox", ME_USER_SANDBOX],
      ["/sandbox", "My sandbox", ME_USER_SANDBOX],
      ["/sandbox/admin", "All sandboxes", ME_ADMIN_SANDBOX],
    ] as const;

    function renderSandboxRoute(route: string) {
      return renderApp(
        <Routes>
          <Route index element={<HomePage />} />
          <Route path="sandbox/request" element={<RequestSandboxPage />} />
          <Route path="sandbox" element={<MySandboxPage />} />
          <Route path="sandbox/admin" element={<AdminSandboxesPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>,
        { route },
      );
    }

    it.each(SANDBOX_PAGES)("flag on: %s renders exactly one h1", async (route, title, me) => {
      setMockIdentity(me);
      const { container } = renderSandboxRoute(route);
      await within(container).findByRole("heading", { level: 1, name: title });
      expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
    });

    it.each(SANDBOX_PAGES)("flag off: %s lands on Home with exactly one h1", async (route) => {
      setMockIdentity(ME_USER);
      const { container } = renderSandboxRoute(route);
      await within(container).findByRole("heading", { level: 1, name: "Your access" });
      expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
    });
  });

  // --- The admin switch itself -------------------------------------------
  /**
   * Every Audit case above depends on `setMockIdentity(ME_ADMIN)` working. If
   * it silently stopped, those cases would render the REFUSAL panel — which has
   * no table, no h1 count problem and no `[role=grid]`, so a "no violations"
   * sweep would pass over it happily. This asserts the two states are actually
   * distinct so that failure mode cannot hide.
   */
  describe("the Audit admin switch", () => {
    it("renders the table and no refusal for an admin", async () => {
      setMockIdentity(ME_ADMIN);
      const { container } = renderApp(<AuditPage />, { route: AUDIT_ROUTE });
      await within(container).findByRole("table", { name: /audit log/i });
      expect(within(container).queryByTestId("audit-not-admin")).not.toBeInTheDocument();
    });

    it("renders the refusal and no table for a non-admin", async () => {
      const { container } = renderApp(<AuditPage />, { route: AUDIT_ROUTE });
      await within(container).findByTestId("audit-not-admin");
      expect(within(container).queryByRole("table", { name: /audit log/i })).not.toBeInTheDocument();
    });
  });
});

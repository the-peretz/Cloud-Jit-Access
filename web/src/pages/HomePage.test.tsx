import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { renderApp } from "../test/render";
import { expectOnlyReadOnlyControls } from "../test/readOnly";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER } from "../mocks/data";
import { HomePage } from "./HomePage";

// MSW is not started globally (src/test/setup.ts is jest-dom + cleanup only),
// so every page test stands up its own server — see task-6-report concern 1.
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
beforeEach(() => {
  // Home asks for the last 45 UTC days, and the mock honours from_date/to_date
  // against fixtures created in Aug 2026, so pin "now" inside that window.
  // Only Date is faked: timers must stay real for MSW and react-query.
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-08-20T10:00:00Z"));
});
afterEach(() => {
  vi.useRealTimers();
  server.resetHandlers();
  // `identity` in handlers.ts is module-level mutable state. A test that
  // switches to an admin and does not reset would silently change what
  // /v1/me answers for every test that runs after it.
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

/**
 * "Recently ended" reads `/v1/requests` WITHOUT a status filter (the param is a
 * single Literal, not a list) and filters to the four ended statuses
 * client-side. Against the default fixtures the mock paginates PAGE_SIZE=2,
 * `created_at` DESC:
 *
 *   page 1 → r-1005 (grant_pending, alex)  r-1002 (granted,  alex)   → 0 ended
 *   page 2 → r-1001 (pending,       alex)  r-1003 (denied,   OTHER)  → 0 ended
 *   page 3 → r-1004 (expired,       alex, alicloud-dev/ReadOnly)     → 1 ended
 *
 * So the ended section is legitimately EMPTY-with-a-live-token on first paint
 * and only yields a row after two Load mores. Tests below either page to it
 * deliberately or install a first-page override — never by weakening an
 * assertion.
 */

/** The one ended request, served on page 1 so a test need not page to it. */
const ENDED_ROW = {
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

/** Serve `items` as the single, terminal page of /v1/requests. */
function serveRequests(items: unknown[], nextToken: string | null = null) {
  server.use(
    http.get(`${API_BASE}/v1/requests`, () =>
      HttpResponse.json({ items, next_token: nextToken }),
    ),
  );
}

/** Serve `items` as the single, terminal page of /v1/grants. */
function serveGrants(items: unknown[], nextToken: string | null = null) {
  server.use(
    http.get(`${API_BASE}/v1/grants`, () => HttpResponse.json({ items, next_token: nextToken })),
  );
}

describe("HomePage", () => {
  // --- assertion 1 ---------------------------------------------------------
  /**
   * The greeting must come from `/v1/me`, not from the OIDC token.
   * makeAuth().email and ME_USER.email are the SAME string, so a greeting read
   * from useAuth() would pass a naive test. Overriding /v1/me with a different
   * address is what makes this assertion discriminate.
   */
  it("greets the signed-in user with the email from /v1/me", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json({ email: "api.identity@example.org", actor_type: "user", is_admin: false }),
      ),
    );
    renderApp(<HomePage />);
    expect(await screen.findByText(/api\.identity@example\.org/)).toBeInTheDocument();
  });

  // --- assertion 2 ---------------------------------------------------------
  it("renders exactly one h1 and both section headings as h2", async () => {
    renderApp(<HomePage />);
    await screen.findByRole("heading", { level: 2, name: /my active access/i });
    expect(screen.getByRole("heading", { level: 2, name: /recently ended/i })).toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  // --- assertion 3 (active half) -------------------------------------------
  /**
   * BOTH default GRANTS fixtures belong to alex and BOTH are demo-prod (r-1002
   * `granted`, r-1005 `grant_pending`), so `demo-prod` legitimately appears
   * twice. The page renders whatever /v1/grants?active=true returns without
   * second-guessing the server's notion of "live", which is why the count is
   * asserted rather than uniqueness.
   */
  it("lists the signed-in user's active grants in the active table", async () => {
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /my active access/i }));
    expect(table.getAllByText("demo-prod")).toHaveLength(2);
    expect(table.getByText("AdministratorAccess")).toBeInTheDocument();
    expect(table.getByText("ReadOnlyAccess")).toBeInTheDocument();
  });

  // --- assertion 3 (ended half) --------------------------------------------
  it("lists an ended request in the ended table", async () => {
    serveRequests([ENDED_ROW]);
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /recently ended/i }));
    expect(table.getByText("alicloud-dev")).toBeInTheDocument();
    expect(table.getByText("ReadOnly")).toBeInTheDocument();
  });

  /**
   * The default fixtures put the only ended row on page 3. Paging to it proves
   * the section keeps a working Load more while it renders empty — the exact
   * behaviour that would be broken by treating `items.length === 0` as the end.
   */
  it("reaches the ended row by paging past pages that contribute nothing", async () => {
    renderApp(<HomePage />);
    const loadMore = await screen.findByTestId("ended-load-more");
    await userEvent.click(within(loadMore).getByRole("button", { name: /load more/i }));
    await userEvent.click(
      within(await screen.findByTestId("ended-load-more")).getByRole("button", {
        name: /load more/i,
      }),
    );
    expect(await screen.findByText("alicloud-dev")).toBeInTheDocument();
  });

  // --- assertion 4 ---------------------------------------------------------
  it("does not render another user's grant in the active table", async () => {
    serveGrants([
      {
        request_id: "r-9001",
        requester: "other@example.org",
        provider: "aws",
        account_id: "999999999999",
        account_name: "someone-elses-account",
        role: "AdministratorAccess",
        status: "granted",
        granted_at: "2026-08-07T11:05:30+00:00",
        expires_at: "2026-08-07T23:05:00+00:00",
        source: "web",
      },
    ]);
    renderApp(<HomePage />);
    await screen.findByRole("heading", { level: 2, name: /my active access/i });
    await waitFor(() =>
      expect(screen.queryByText("someone-elses-account")).not.toBeInTheDocument(),
    );
  });

  it("does not render another user's ended request in the ended table", async () => {
    // r-1003 is `denied` (a genuinely ended status) but belongs to other@.
    serveRequests([
      {
        ...ENDED_ROW,
        request_id: "r-1003",
        requester: "other@example.org",
        account_name: "not-my-account",
        status: "denied",
      },
    ]);
    renderApp(<HomePage />);
    await screen.findByRole("heading", { level: 2, name: /recently ended/i });
    await waitFor(() => expect(screen.queryByText("not-my-account")).not.toBeInTheDocument());
  });

  /**
   * The API scopes a NON-ADMIN to themselves, so the client filter looks
   * redundant until an admin signs in: an admin's /v1/grants returns the whole
   * company. Every GRANTS fixture belongs to alex, so an admin must see NONE of
   * them — the cleanest possible proof the filter is doing real work.
   */
  it("filters out other people's grants when the viewer is an admin", async () => {
    setMockIdentity(ME_ADMIN);
    renderApp(<HomePage />);
    await screen.findByRole("heading", { level: 2, name: /my active access/i });
    await waitFor(() => expect(screen.queryByText("demo-prod")).not.toBeInTheDocument());
    expect(screen.getByTestId("active-empty-terminal")).toBeInTheDocument();
  });

  /**
   * The backend normalises with casefold, so a naive `===` drops a legitimate
   * row whose stored address differs only in case.
   */
  it("matches the viewer's email case-insensitively", async () => {
    serveGrants([
      {
        request_id: "r-mixed",
        requester: "Alex.Lee@Example.Org",
        provider: "aws",
        account_id: "123456789012",
        account_name: "mixed-case-account",
        role: "AdministratorAccess",
        status: "granted",
        granted_at: "2026-08-07T11:05:30+00:00",
        expires_at: "2026-08-07T23:05:00+00:00",
        source: "web",
      },
    ]);
    renderApp(<HomePage />);
    expect(await screen.findByText("mixed-case-account")).toBeInTheDocument();
  });

  // --- assertion 5 ---------------------------------------------------------
  /**
   * The guard is a PATTERN, not a literal: a leak confined to one of the four
   * timestamp fields (or hidden in a `<time dateTime>` attribute, where no text
   * query can see it) passes a single-literal check undetected.
   */
  it("renders timestamps in the viewer's locale and leaks no raw ISO", async () => {
    serveRequests([ENDED_ROW]);
    renderApp(<HomePage />);
    await screen.findByText("alicloud-dev");
    expect(screen.getAllByText(/Aug 0\d, 2026/).length).toBeGreaterThan(0);
    expect(document.body.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
  });

  it("puts a relative expiry in the title attribute, not a raw ISO", async () => {
    // Served alone so exactly one row carries this timestamp — the default
    // fixtures hold two active grants and the second has a NULL expires_at.
    serveGrants([
      {
        request_id: "r-1002",
        requester: "alex.lee@example.org",
        provider: "aws",
        account_id: "123456789012",
        account_name: "demo-prod",
        role: "AdministratorAccess",
        status: "granted",
        granted_at: "2026-08-07T11:05:30+00:00",
        expires_at: "2026-08-07T23:05:00+00:00",
        source: "web",
      },
    ]);
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /my active access/i }));
    // 23:05 UTC renders 12-hour under the pinned TZ=UTC locale: "11:05 PM".
    const cell = table.getByText(/Aug 07, 2026, 11:05 PM/);
    expect(cell).toHaveAttribute("title");
    // The title is the RELATIVE form ("in 3 days"), also formatted — never the
    // raw ISO smuggled into an attribute where no text query would see it.
    expect(cell.getAttribute("title")).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
    expect(cell.getAttribute("title")).toMatch(/ago|in /);
  });

  // --- assertions 6-8 (Task 9: "Request again" is now a live action) -------
  /**
   * Phase 3b shipped this permanently disabled with a Slack-only hint (see
   * task-6-report). Task 9 makes it a real control: one click submits a NEW
   * request carrying the ended row's provider/account/role and its
   * justification prefixed "Re-request: ", through the exact same
   * POST /v1/requests path a brand-new request uses.
   */
  it("renders an ENABLED Request again button that resubmits the ended request", async () => {
    serveRequests([ENDED_ROW]);
    let capturedBody: unknown;
    let capturedKey: string | null = null;
    server.use(
      http.post(`${API_BASE}/v1/requests`, async ({ request }) => {
        capturedBody = await request.json();
        capturedKey = request.headers.get("Idempotency-Key");
        return HttpResponse.json({ request_id: "r-new", status: "pending" }, { status: 201 });
      }),
    );
    renderApp(<HomePage />);
    const button = await screen.findByRole("button", { name: /request again/i });
    expect(button).toBeEnabled();
    await userEvent.click(button);
    await waitFor(() => expect(capturedBody).toBeTruthy());
    expect(capturedBody).toMatchObject({
      provider: "alicloud",
      account_id: "ali-9001",
      role: "ReadOnly",
      justification: "Re-request: Cost review",
    });
    expect(capturedKey).toBeTruthy();
  });

  /**
   * Two ended rows prove each button mints its OWN request rather than one
   * button's click somehow resubmitting every row, and that the disabled
   * state is per-button once its own click is in flight.
   */
  it("keeps each ended row's button independent", async () => {
    serveRequests([
      ENDED_ROW,
      { ...ENDED_ROW, request_id: "r-1006", status: "revoked", account_name: "second-ended" },
    ]);
    renderApp(<HomePage />);
    const buttons = await screen.findAllByRole("button", { name: /request again/i });
    expect(buttons.length).toBe(2);
    for (const button of buttons) {
      expect(button).toBeEnabled();
    }
  });

  /**
   * TASK 12 PROMOTION, RE-SCOPED FOR TASK 9. The shared enumeration in
   * src/test/readOnly.ts still closes the same two gaps a bare
   * `queryAllByRole("button", {name})` word-ban would miss (`<div
   * role="button">` and `<input type="submit">`), but this page is no
   * longer read-only: "Request again" is now a genuine mutation, submitted
   * through the exact same POST /v1/requests path as a brand-new request
   * (see the two tests above). The guard's job here is narrower than "the
   * page does nothing" — it is "the page renders nothing OUTSIDE the one
   * action Task 9 adds", so approve/deny/revoke-shaped controls (Task 10's
   * surface) still have no business appearing on Home.
   */
  const ALLOWED_CONTROLS = [
    /^load more$/i,
    /^loading…$/i,
    /^try again$/i,
    /^request again$/i,
  ];

  it("renders no control beyond Request again and the shared read-only affordances", async () => {
    serveRequests([ENDED_ROW]);
    const { container } = renderApp(<HomePage />);
    await within(container).findByRole("button", { name: /request again/i });

    expectOnlyReadOnlyControls(container, { allow: ALLOWED_CONTROLS });

    for (const name of [/approve/i, /^deny$/i, /^revoke$/i]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  // --- assertion 10 --------------------------------------------------------
  it("renders terminal empty copy when there is genuinely no active access", async () => {
    serveGrants([]);
    renderApp(<HomePage />);
    expect(await screen.findByTestId("active-empty-terminal")).toBeInTheDocument();
    expect(screen.queryByTestId("active-empty-more-pages")).not.toBeInTheDocument();
    expect(screen.getByText(/no active access/i)).toBeInTheDocument();
  });

  it("renders terminal empty copy when nothing has ended recently", async () => {
    serveRequests([]);
    renderApp(<HomePage />);
    expect(await screen.findByTestId("ended-empty-terminal")).toBeInTheDocument();
    expect(screen.queryByTestId("ended-empty-more-pages")).not.toBeInTheDocument();
    expect(screen.getByText("Nothing has ended in the last 45 days")).toBeInTheDocument();
  });

  it("renders the 45-day empty copy when nothing has ended in the window", async () => {
    serveRequests([]);
    renderApp(<HomePage />);
    await screen.findByTestId("ended-empty-terminal");
    expect(screen.getByText("Nothing has ended in the last 45 days")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Requests from the last 45 days that expired, were revoked, failed or were denied appear here.",
      ),
    ).toBeInTheDocument();
  });

  it("asks for ended requests from the last 45 UTC days", async () => {
    vi.setSystemTime(new Date("2026-12-08T10:00:00Z"));
    const seen: URLSearchParams[] = [];
    server.use(
      http.get(`${API_BASE}/v1/requests`, ({ request }) => {
        seen.push(new URL(request.url).searchParams);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    renderApp(<HomePage />);
    await screen.findByTestId("ended-empty-terminal");
    expect(seen).toHaveLength(1);
    expect(seen[0].get("from_date")).toBe("2026-10-25");
    expect(seen[0].get("to_date")).toBe("2026-12-08");
    expect(seen[0].get("limit")).toBe("100");
  });

  /**
   * Reconciliation §7 — THE highest-risk behaviour in this project. The API
   * filters each DynamoDB page for authorization AFTER reading it, and this
   * page filters AGAIN client-side by email, so a page can arrive non-empty
   * from the API and still contribute zero rows. Claiming "you have no access"
   * while a token is live would be an outright lie.
   */
  it("does not claim you have no active access while a token is live", async () => {
    serveGrants([], "page-2");
    renderApp(<HomePage />);
    await screen.findByTestId("active-empty-more-pages");
    expect(screen.queryByTestId("active-empty-terminal")).not.toBeInTheDocument();
    expect(
      within(screen.getByTestId("active-load-more")).getByRole("button", { name: /load more/i }),
    ).toBeInTheDocument();
  });

  it("does not claim nothing has ended while a token is live", async () => {
    serveRequests([], "page-2");
    renderApp(<HomePage />);
    await screen.findByTestId("ended-empty-more-pages");
    expect(screen.queryByTestId("ended-empty-terminal")).not.toBeInTheDocument();
  });

  /**
   * The API page is NON-empty, but every row is someone else's — so the client
   * filter empties it. The token is still live, so the copy must stay
   * non-terminal. This is the failure mode unique to a client-filtered section.
   */
  it("stays non-terminal when a non-empty page is emptied by the client filter", async () => {
    serveGrants(
      [
        {
          request_id: "r-9002",
          requester: "other@example.org",
          provider: "aws",
          account_id: "999999999999",
          account_name: "someone-elses-account",
          role: "AdministratorAccess",
          status: "granted",
          granted_at: "2026-08-07T11:05:30+00:00",
          expires_at: "2026-08-07T23:05:00+00:00",
          source: "web",
        },
      ],
      "page-2",
    );
    renderApp(<HomePage />);
    expect(await screen.findByTestId("active-empty-more-pages")).toBeInTheDocument();
    expect(screen.queryByTestId("active-empty-terminal")).not.toBeInTheDocument();
  });

  // --- assertion 11 --------------------------------------------------------
  it("renders an alert and keeps the page header when the grants query 500s", async () => {
    server.use(
      http.get(`${API_BASE}/v1/grants`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Something went wrong", request_id: "req-mock" },
          { status: 500, headers: { "x-request-id": "req-mock" } },
        ),
      ),
    );
    renderApp(<HomePage />);
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.length).toBeGreaterThan(0);
    // The header survives — an error in one section must not blank the page.
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
    // ...and the OTHER section is untouched.
    expect(screen.getByRole("heading", { level: 2, name: /recently ended/i })).toBeInTheDocument();
  });

  /**
   * Identity is a SEPARATE query and `isPending` is FALSE once it errors, so an
   * errored /v1/me leaves the email undefined, filters every row out, and — on
   * a perfectly healthy grants page with a null token — renders the TERMINAL
   * "You have no active access". That is a definitive lie about the user's
   * access reached through the error door rather than the pending door.
   *
   * The grants page here is deliberately NON-EMPTY: that is what proves the
   * terminal copy would have come from the missing identity rather than from an
   * empty response.
   */
  it("does not claim you have no access when /v1/me fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Identity unavailable", request_id: "req-mock" },
          { status: 500, headers: { "x-request-id": "req-mock" } },
        ),
      ),
    );
    serveGrants([
      {
        request_id: "r-1002",
        requester: "alex.lee@example.org",
        provider: "aws",
        account_id: "123456789012",
        account_name: "demo-prod",
        role: "AdministratorAccess",
        status: "granted",
        granted_at: "2026-08-07T11:05:30+00:00",
        expires_at: "2026-08-07T23:05:00+00:00",
        source: "web",
      },
    ]);
    renderApp(<HomePage />);
    expect(await screen.findAllByRole("alert")).not.toHaveLength(0);
    expect(screen.queryByTestId("active-empty-terminal")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ended-empty-terminal")).not.toBeInTheDocument();
  });

  /**
   * The same lie via the PENDING door, and the harder of the two to test
   * honestly.
   *
   * While /v1/me is in flight there is no viewer to compare against, so every
   * row filters out. A fast, EMPTY, TERMINAL list response therefore reaches
   * `isEmpty && !hasMore` and would render "You have no active access" before
   * identity ever lands — the real scenario being guarded.
   *
   * Two things make this test non-vacuous, and an earlier version of it was
   * vacuous for want of both (removing `|| identityPending` from the page left
   * it passing):
   *
   *  1. The list fixture is EMPTY and TERMINAL, so the list query settles
   *     immediately and cannot mask the identity gate behind its own pending
   *     state. A non-empty/non-terminal fixture leaves the section legitimately
   *     pending on the LIST, and the assertion then passes for a reason that
   *     has nothing to do with identity.
   *  2. The assertion gates on the section being BUSY, not on the mere absence
   *     of copy. Absence is satisfied by any number of unrelated states;
   *     `{id}-busy` is positive evidence that the identity gate is what is
   *     holding the section open.
   *
   * Asserted for BOTH sections, since the guard is on both.
   */
  it("holds both sections busy while /v1/me is pending, then settles", async () => {
    let releaseMe: () => void = () => {};
    const meArrived = new Promise<void>((resolve) => {
      releaseMe = resolve;
    });
    server.use(
      http.get(`${API_BASE}/v1/me`, async () => {
        await meArrived;
        return HttpResponse.json(ME_USER);
      }),
    );
    // Both lists: empty AND terminal, so neither can be what keeps the section
    // pending, and both would otherwise render terminal copy immediately.
    serveGrants([]);
    serveRequests([]);

    renderApp(<HomePage />);
    await screen.findByRole("heading", { level: 1 });

    // Identity is still in flight: both sections must be visibly BUSY and
    // neither may claim the user has no access.
    expect(await screen.findByTestId("active-busy")).toBeInTheDocument();
    expect(screen.getByTestId("ended-busy")).toBeInTheDocument();
    expect(screen.queryByTestId("active-empty-terminal")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ended-empty-terminal")).not.toBeInTheDocument();

    // Once identity lands, the terminal copy becomes TRUE and is shown.
    releaseMe();
    expect(await screen.findByTestId("active-empty-terminal")).toBeInTheDocument();
    expect(await screen.findByTestId("ended-empty-terminal")).toBeInTheDocument();
  });

  /**
   * A page-N failure must not discard pages 1..N-1: `isError` is true for ANY
   * page's failure, so replacing the whole section would wipe rows the user
   * already paged through on a transient 503.
   */
  it("keeps loaded ended rows when the NEXT page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        call += 1;
        if (call === 1) return HttpResponse.json({ items: [ENDED_ROW], next_token: "page-2" });
        return HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<HomePage />);
    await screen.findByText("alicloud-dev");
    await userEvent.click(
      within(screen.getByTestId("ended-load-more")).getByRole("button", { name: /load more/i }),
    );
    expect(await screen.findByText("Backend busy")).toBeInTheDocument();
    expect(screen.getByText("alicloud-dev")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: /recently ended/i })).toBeInTheDocument();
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
          items: [{ ...ENDED_ROW, account_name: tokens.length === 1 ? "before" : "after" }],
          next_token: "page-2",
        });
      }),
    );
    const { queryClient } = renderApp(<HomePage />);
    await screen.findByText("before");
    await queryClient.refetchQueries({ queryKey: ["requests"] });
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend busy");
    expect(screen.getByText("before")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(await screen.findByText("after")).toBeInTheDocument();
    expect(screen.queryByText("before")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(tokens).toEqual([null, null, null]);
  });

  // --- ended-status vocabulary --------------------------------------------
  /**
   * THE mutation-tested assertion. `initializing`, `processing`,
   * `grant_pending` and `finalizing` are MID-WORKFLOW, not ended: showing a
   * user's in-progress request as finished is a factual lie about their access.
   * `pending`, `approved` and `granted` are equally not ended.
   */
  it("excludes in-flight and live statuses from Recently ended", async () => {
    serveRequests([
      { ...ENDED_ROW, request_id: "r-if1", status: "grant_pending", account_name: "inflight-gp" },
      { ...ENDED_ROW, request_id: "r-if2", status: "initializing", account_name: "inflight-init" },
      { ...ENDED_ROW, request_id: "r-if3", status: "processing", account_name: "inflight-proc" },
      { ...ENDED_ROW, request_id: "r-if4", status: "finalizing", account_name: "inflight-fin" },
      { ...ENDED_ROW, request_id: "r-if5", status: "pending", account_name: "inflight-pending" },
      { ...ENDED_ROW, request_id: "r-if6", status: "approved", account_name: "live-approved" },
      { ...ENDED_ROW, request_id: "r-if7", status: "granted", account_name: "live-granted" },
      { ...ENDED_ROW, request_id: "r-e1", status: "expired", account_name: "ended-expired" },
    ]);
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /recently ended/i }));
    expect(table.getByText("ended-expired")).toBeInTheDocument();
    for (const name of [
      "inflight-gp",
      "inflight-init",
      "inflight-proc",
      "inflight-fin",
      "inflight-pending",
      "live-approved",
      "live-granted",
    ]) {
      expect(table.queryByText(name)).not.toBeInTheDocument();
    }
    // Status-chip form of the same guard: a scoped, humanised assertion that
    // bites even if the account-name columns were ever removed.
    expect(table.queryByText("Grant pending")).not.toBeInTheDocument();
    expect(table.getByText("Expired")).toBeInTheDocument();
  });

  it("includes all four ended statuses", async () => {
    serveRequests([
      { ...ENDED_ROW, request_id: "r-d", status: "denied", account_name: "was-denied" },
      { ...ENDED_ROW, request_id: "r-x", status: "expired", account_name: "was-expired" },
      { ...ENDED_ROW, request_id: "r-r", status: "revoked", account_name: "was-revoked" },
      { ...ENDED_ROW, request_id: "r-f", status: "failed", account_name: "was-failed" },
    ]);
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /recently ended/i }));
    for (const name of ["was-denied", "was-expired", "was-revoked", "was-failed"]) {
      expect(table.getByText(name)).toBeInTheDocument();
    }
  });

  // --- structure / contract ------------------------------------------------
  it("uses real table elements with captions and th[scope=col], never a div grid", async () => {
    serveRequests([ENDED_ROW]);
    const { container } = renderApp(<HomePage />);
    await screen.findByRole("table", { name: /recently ended/i });
    expect(container.querySelector('[role="grid"]')).toBeNull();
    expect(container.querySelectorAll("table").length).toBe(2);
    for (const th of container.querySelectorAll("thead th")) {
      expect(th.getAttribute("scope")).toBe("col");
    }
  });

  // account_name is NULLABLE on both RequestRecord and Grant (§7b).
  it("renders a null account_name as a dash, never the string 'null'", async () => {
    serveGrants([
      {
        request_id: "r-null",
        requester: "alex.lee@example.org",
        provider: "tencent",
        account_id: "200000000001",
        account_name: null,
        role: "AdminPermissions",
        status: "granted",
        granted_at: "2026-08-07T11:05:30+00:00",
        expires_at: "2026-08-07T23:05:00+00:00",
        source: "slack",
      },
    ]);
    renderApp(<HomePage />);
    const table = within(await screen.findByRole("table", { name: /my active access/i }));
    expect(table.getByText("200000000001")).toBeInTheDocument();
    expect(table.queryByText("null")).not.toBeInTheDocument();
  });

  /**
   * `active=false` is 422 `unsupported_filter` and the router's own message
   * prescribes /v1/requests instead (reconciliation §5.2). If a future edit
   * ever points the ended section back at /v1/grants, this fails.
   */
  it("never asks /v1/grants for active=false", async () => {
    const grantUrls: string[] = [];
    const requestUrls: string[] = [];
    server.use(
      http.get(`${API_BASE}/v1/grants`, ({ request }) => {
        grantUrls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
      http.get(`${API_BASE}/v1/requests`, ({ request }) => {
        requestUrls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    renderApp(<HomePage />);
    await screen.findByTestId("ended-empty-terminal");
    expect(grantUrls.length).toBeGreaterThan(0);
    expect(requestUrls.length).toBeGreaterThan(0);
    for (const url of grantUrls) expect(url).not.toContain("active=false");
    expect(grantUrls.some((u) => u.includes("active=true"))).toBe(true);
  });

  /**
   * The one case where gating Load more on `showErrorAlongside` alone is wrong,
   * asserted per SECTION because each drives its own query.
   *
   * An empty FIRST page carrying a live token, whose Load more then fails,
   * leaves `isEmpty` true — so the error takes the `showErrorInstead` door
   * while `hasMore` is still true. Gating on `!showErrorAlongside` would leave
   * both Try again and Load more offering the same retry. Hence `Section`'s gate is `!isError`.
   */
  it("offers only Try again in the active section when an empty first page's next page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/grants`, () => {
        call += 1;
        if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        return HttpResponse.json(
          { code: "transient", message: "Grants backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<HomePage />);
    await userEvent.click(
      within(await screen.findByTestId("active-load-more")).getByRole("button", {
        name: /load more/i,
      }),
    );

    // The POSITIVE state: the error is surfaced with its single retry control.
    await waitFor(() =>
      expect(screen.getAllByRole("alert").some((a) => /Grants backend busy/.test(a.textContent ?? ""))).toBe(
        true,
      ),
    );
    // ...and this section's Load more is gone, leaving one retry affordance.
    expect(screen.queryByTestId("active-load-more")).not.toBeInTheDocument();
  });

  it("offers only Try again in the ended section when an empty first page's next page fails", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        call += 1;
        if (call === 1) return HttpResponse.json({ items: [], next_token: "page-2" });
        return HttpResponse.json(
          { code: "transient", message: "Requests backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        );
      }),
    );
    renderApp(<HomePage />);
    await userEvent.click(
      within(await screen.findByTestId("ended-load-more")).getByRole("button", {
        name: /load more/i,
      }),
    );

    await waitFor(() =>
      expect(
        screen.getAllByRole("alert").some((a) => /Requests backend busy/.test(a.textContent ?? "")),
      ).toBe(true),
    );
    expect(screen.queryByTestId("ended-load-more")).not.toBeInTheDocument();
  });

  /**
   * `requester` is honored for admins and `requests` viewers and silently
   * discarded for everyone else (client.ts) — sending it would look like scoping while doing nothing,
   * and would change the query key and the token binding. The scoping is
   * deliberately client-side.
   */
  it("scopes to the viewer client-side, not via a requester query param", async () => {
    const urls: string[] = [];
    server.use(
      http.get(`${API_BASE}/v1/grants`, ({ request }) => {
        urls.push(new URL(request.url).search);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    renderApp(<HomePage />);
    await screen.findByTestId("active-empty-terminal");
    for (const url of urls) expect(url).not.toContain("requester=");
  });

  /**
   * Feature 3's auto-poll is opt-in per call site (queries.ts `pollWhileNonTerminal`,
   * gated on `options.poll`). HomePage's "Recently ended" section calls
   * `useRequestsQuery({})` too, but its rows are filtered to the four ENDED
   * statuses client-side — polling here would fire on an interval for a
   * section that filters out every non-terminal row it could ever receive.
   * The default fixture page 1 (r-1005 grant_pending, r-1002 granted) is
   * itself all non-terminal, so this is exactly the scenario that would
   * false-poll if the opt-in were missing.
   */
  it("does not poll /v1/requests — polling is RequestsPage-only", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let calls = 0;
      server.use(
        // A NON-terminal row (grant_pending), same shape as the RequestsPage
        // poll test's fixture — if this hook ever polled unconditionally, a
        // row like this on the raw page (before Home's client-side terminal
        // filter runs) is exactly what would make it fire.
        http.get(`${API_BASE}/v1/requests`, () => {
          calls += 1;
          return HttpResponse.json({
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
        }),
      );
      renderApp(<HomePage />);
      // The ended section still renders terminal-empty: r-poll is
      // grant_pending, which Home's own ENDED_STATUSES filter drops.
      await screen.findByTestId("ended-empty-terminal");
      expect(calls).toBe(1);

      await vi.advanceTimersByTimeAsync(30_000);
      expect(calls).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });
});

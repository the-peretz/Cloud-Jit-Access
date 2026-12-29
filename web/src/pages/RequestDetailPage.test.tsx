import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { Route, Routes } from "react-router";
import { renderApp } from "../test/render";
import { CONTROL_SELECTOR, controlName, expectOnlyReadOnlyControls } from "../test/readOnly";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_USER, REQUESTS, meWithPermissions } from "../mocks/data";
import { RequestDetailPage } from "./RequestDetailPage";

// MSW is not started globally (src/test/setup.ts is jest-dom + cleanup only).
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

/**
 * The summary `<dl>`, located via one of its labels. Timeline actors repeat the
 * same email addresses the summary shows, so value assertions must be scoped.
 */
function summaryOf(label: string): HTMLElement {
  const dl = screen.getByText(label).closest("dl");
  if (!dl) throw new Error(`No <dl> ancestor for the "${label}" field`);
  return dl as HTMLElement;
}

/** Mount the page under its real route so `useParams().id` resolves. */
function renderDetail(id: string) {
  return renderApp(
    <Routes>
      <Route path="/requests/:id" element={<RequestDetailPage />} />
    </Routes>,
    { route: `/requests/${id}` },
  );
}

describe("RequestDetailPage", () => {
  it("titles the page with the request id", async () => {
    renderDetail("r-1002");
    expect(
      await screen.findByRole("heading", { level: 1, name: /r-1002/ }),
    ).toBeInTheDocument();
  });

  it("renders exactly one h1", async () => {
    const { container } = renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    expect(container.querySelectorAll("h1")).toHaveLength(1);
  });

  it("shows the status chip for the request", async () => {
    renderDetail("r-1002");
    // r-1002 is `granted` in the fixtures. Queried by the chip's `status` role
    // rather than by text: "Granted" is also the label of the granted_at field.
    const chip = await screen.findByRole("status");
    expect(chip).toHaveTextContent("Granted");
    // Humanised, never the raw snake_case wire value.
    expect(screen.queryByText("granted")).not.toBeInTheDocument();
  });

  /**
   * Field labels use the SHIPPED names: `requester`, `resolved_at` (labelled
   * "Resolved", not "Decided"), `approver`. There is deliberately no
   * "Principal" — schemas.py keeps provider principal ids off the API surface.
   */
  it("labels every summary field", async () => {
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    for (const label of [
      "Requester",
      "Provider",
      "Account",
      "Role",
      "Source",
      "Approver",
      "Created",
      "Resolved",
      "Expires",
    ]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });

  it("renders the summary values from the shipped field names", async () => {
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    // Scoped to the summary list: the same addresses also appear as timeline
    // actors, so an unscoped getByText would be ambiguous.
    const summary = within(summaryOf("Requester"));
    expect(summary.getByText("alex.lee@example.org")).toBeInTheDocument();
    expect(summary.getByText("AdministratorAccess")).toBeInTheDocument();
    expect(summary.getByText("web")).toBeInTheDocument();
    expect(summary.getByText("admin@example.org")).toBeInTheDocument();
  });

  it("renders no Principal field, which the API does not expose", async () => {
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    expect(screen.queryByText(/principal/i)).not.toBeInTheDocument();
  });

  it("renders the justification", async () => {
    renderDetail("r-1002");
    expect(await screen.findByText("Hotfix deploy")).toBeInTheDocument();
  });

  it("shows the audit timeline oldest-first", async () => {
    renderDetail("r-1002");
    const list = await screen.findByRole("list", { name: /audit timeline/i });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[0]).toHaveTextContent("Request created");
    expect(items[1]).toHaveTextContent("Request approved");
    expect(items[2]).toHaveTextContent("Grant created");
  });

  it("links back to the requests list", async () => {
    renderDetail("r-1002");
    expect(await screen.findByRole("link", { name: /back to requests/i })).toHaveAttribute(
      "href",
      "/requests",
    );
  });

  it("labels a failed request’s reason 'Why it failed'", async () => {
    const record = {
      ...REQUESTS[0],
      status: "failed",
      denial_reason: "You have no account in Dev.",
    };
    server.use(
      http.get(`${API_BASE}/v1/requests/:id`, () =>
        HttpResponse.json({ request: record, audit_timeline: [] }),
      ),
    );
    renderDetail(record.request_id);
    expect(await screen.findByText(record.denial_reason)).toBeInTheDocument();
    expect(screen.getByText("Why it failed")).toBeInTheDocument();
    expect(screen.queryByText("Denial reason")).not.toBeInTheDocument();
  });

  it("shows a denial reason only when the request carries one", async () => {
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    // r-1002 has denial_reason: null.
    expect(screen.queryByText(/denial reason/i)).not.toBeInTheDocument();
  });

  it("renders the denial reason for a denied request", async () => {
    renderDetail("r-1003");
    expect(await screen.findByText(/denial reason/i)).toBeInTheDocument();
    expect(
      screen.getByText("Use the staging account for test traffic"),
    ).toBeInTheDocument();
  });

  it("renders a null account_name as a dash, never the string 'null'", async () => {
    // r-1003 is the null-account_name fixture row.
    renderDetail("r-1003");
    await screen.findByRole("heading", { level: 1, name: /r-1003/ });
    expect(screen.queryByText("null")).not.toBeInTheDocument();
    expect(screen.getByText(/200000000001/)).toBeInTheDocument();
  });

  /**
   * `expires_at: null` must reach `formatDateTime`, which returns an em dash —
   * NOT `new Date(null)`, which renders "Invalid Date". r-1005 also has an
   * empty audit timeline, exercising the EmptyState branch.
   */
  it("renders a null expires_at as an em dash, not 'Invalid Date'", async () => {
    renderDetail("r-1005");
    await screen.findByRole("heading", { level: 1, name: /r-1005/ });
    expect(screen.queryByText(/invalid date/i)).not.toBeInTheDocument();
    const expires = screen.getByText("Expires").closest("div");
    expect(expires).not.toBeNull();
    expect(within(expires as HTMLElement).getByText("—")).toBeInTheDocument();
  });

  it("renders the timeline empty state when a request has no audit events", async () => {
    renderDetail("r-1005");
    expect(await screen.findByText("No audit events recorded")).toBeInTheDocument();
  });

  it("marks the container busy while loading", () => {
    const { container } = renderDetail("r-1002");
    expect(container.querySelector('[aria-busy="true"]')).not.toBeNull();
  });

  /**
   * A 404 surfaces the API's OWN envelope message. The shipped handler answers
   * "Request not found" — "not found" and "not yours" are deliberately the same
   * response, since a distinguishable 403 would be an id-enumeration oracle.
   */
  it("renders the API's 404 envelope as an alert with no id-bearing h1", async () => {
    renderDetail("r-9999");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Request not found");
    // The h1 must not claim a request that does not exist.
    expect(screen.queryByRole("heading", { level: 1, name: /r-9999/ })).toBeNull();
    // ...but the page still carries exactly one h1 for a11y.
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  /**
   * A 404 is terminal: the id does not resolve, so refetching it can only ever
   * produce the same 404. Offering "Try again" would be a control that cannot
   * succeed. This distinguishes not-found from a transient failure BEHAVIOURALLY
   * without giving it distinguishable copy — which would reintroduce the
   * id-enumeration oracle the API deliberately removed.
   */
  it("offers no retry on a 404, which can never succeed", async () => {
    renderDetail("r-9999");
    await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: /try again/i })).not.toBeInTheDocument();
  });

  it("offers a retry on a transient server error, which can", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests/:id`, () =>
        HttpResponse.json(
          { code: "transient", message: "Backend busy", request_id: "req-503" },
          { status: 503, headers: { "x-request-id": "req-503" } },
        ),
      ),
    );
    renderDetail("r-1002");
    await screen.findByRole("alert");
    expect(screen.getByRole("button", { name: /try again/i })).toBeInTheDocument();
  });

  it("surfaces a server error with its request id", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests/:id`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Backend exploded", request_id: "req-999" },
          { status: 500, headers: { "x-request-id": "req-999" } },
        ),
      ),
    );
    renderDetail("r-1002");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Backend exploded");
    expect(alert).toHaveTextContent("req-999");
  });

  /**
   * The guard is a PATTERN, not a literal.
   *
   * Asserting one exact ISO string only covers the timestamp that happens to
   * carry it — `created_at` here. A leak confined to `expires_at`, `resolved_at`
   * or `granted_at` passed that check completely undetected (verified by
   * mutation: adding `<time dateTime={iso}>` to the Expires field alone left
   * 21/21 green). Matching the ISO SHAPE closes the whole class, including a
   * future `<time dateTime>` added to the shared Timestamp component — the most
   * likely regression, since it is the natural markup and hides the raw value in
   * an attribute where no text query can see it.
   */
  it("renders timestamps in the viewer's locale, never raw ISO", async () => {
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    expect(screen.getAllByText(/Aug 07, 2026/).length).toBeGreaterThan(0);
    expect(document.body.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
  });

  // r-1002's expires_at/resolved_at/granted_at are the fields the old
  // single-literal assertion left uncovered; r-1005 additionally exercises a
  // null expires_at. Neither may leak an ISO string in text OR in an attribute.
  it("leaks no raw ISO from any timestamp field, including nullable ones", async () => {
    renderDetail("r-1005");
    await screen.findByRole("heading", { level: 1, name: /r-1005/ });
    expect(document.body.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
  });

  /**
   * Phase 3b is READ-ONLY: approvals stay in Slack.
   *
   * TASK 12 PROMOTION. This was the fourth page still on the old
   * `queryByRole("button", {name})` word-ban form, carrying both shapes Task 11
   * proved exploitable: `<div role="button">Revoke</div>` and
   * `<input type="submit" value="Revoke">` (whose name lives in `value`, so a
   * textContent read sees it as unnamed). The shared enumeration in
   * src/test/readOnly.ts closes both.
   *
   * The page's only affordance is a back-link, so the allowlist holds exactly
   * that one name. `expectAny` is left at its default (true): since `[href]`
   * joined the enumeration the back-link IS enumerated, so the non-vacuity
   * check is meaningful here and switching it off would needlessly weaken it.
   *
   * This page is also why the shared helper's default href pattern is the
   * portable "internal path" one rather than Audit's `^/requests/` — it links
   * to "/requests" with no trailing slash and would fail the tighter pattern.
   */
  // Task 12: `RequestSummary` (src/api/schemas.py) gained `requested_duration_
  // hours`/`approved_duration_hours` so a capped requester can see 12 -> 4.
  // Rendered through the page's existing local `<Field label value>` helper
  // as plain hour figures, NOT through `formatDateTime` -- that helper is for
  // timestamps, and an hour count run through it would render nonsense (or
  // the "Invalid Date" a raw number can produce).
  it("renders both durations when the grant was capped", async () => {
    server.use(
      http.get(`${API_BASE}/v1/requests/:id`, () =>
        HttpResponse.json({
          request: {
            request_id: "r-1002",
            requester: "alex.lee@example.org",
            provider: "aws",
            account_id: "123456789012",
            account_name: "demo-prod",
            role: "AdministratorAccess",
            status: "granted",
            justification: "Hotfix deploy",
            source: "web",
            created_at: "2026-08-07T11:00:00+00:00",
            approver: "admin@example.org",
            resolved_at: "2026-08-07T11:05:00+00:00",
            granted_at: "2026-08-07T11:05:30+00:00",
            expires_at: "2026-08-07T23:05:00+00:00",
            denial_reason: null,
            requested_duration_hours: 12,
            approved_duration_hours: 4,
          },
          audit_timeline: [],
        }),
      ),
    );
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });

    expect(screen.getByText("Requested duration")).toBeInTheDocument();
    expect(screen.getByText("Approved duration")).toBeInTheDocument();
    // Scoped to each field's own container (not the whole summary `<dl>`,
    // which also holds the account_id span -- "12" would otherwise match the
    // account id "123456789012" too), and exact text: a plain hour figure,
    // never run through formatDateTime.
    const requestedField = screen.getByText("Requested duration").closest("div");
    expect(requestedField).not.toBeNull();
    expect(within(requestedField as HTMLElement).getByText("12h")).toBeInTheDocument();
    const approvedField = screen.getByText("Approved duration").closest("div");
    expect(approvedField).not.toBeNull();
    expect(within(approvedField as HTMLElement).getByText("4h")).toBeInTheDocument();
    // Plain hour figures, never run through formatDateTime -- a raw integer
    // fed through that helper would render "Invalid Date".
    expect(screen.queryByText(/invalid date/i)).not.toBeInTheDocument();
  });

  it("renders nothing extra when neither duration is set", async () => {
    // r-1002's shipped fixture carries neither field (both undefined/absent),
    // matching every real pre-Task-1 row.
    renderDetail("r-1002");
    await screen.findByRole("heading", { level: 1, name: /r-1002/ });
    expect(screen.queryByText("Requested duration")).not.toBeInTheDocument();
    expect(screen.queryByText("Approved duration")).not.toBeInTheDocument();
  });

  it("renders no approve, deny, or revoke control", async () => {
    const { container } = renderDetail("r-1002");
    await within(container).findByRole("heading", { level: 1, name: /r-1002/ });

    expectOnlyReadOnlyControls(container, { allow: [/^back to requests$/i] });

    // Layered word ban over the same hardened element set.
    for (const el of container.querySelectorAll(CONTROL_SELECTOR)) {
      expect(controlName(el)).not.toMatch(/approve|deny|revoke/i);
    }
    for (const name of [/approve/i, /deny/i, /revoke/i]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  describe("auto-poll while non-terminal (Feature 3)", () => {
    // See queries.test.tsx for why `shouldAdvanceTime` is required alongside
    // fake timers: waitFor's own internal setTimeout only auto-detects jest
    // fake timers, so a bare vi.useFakeTimers() would hang it.
    beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
    afterEach(() => vi.useRealTimers());

    it("polls again after 10s while the request is non-terminal (grant_pending)", async () => {
      let calls = 0;
      server.use(
        http.get(`${API_BASE}/v1/requests/r-1005`, () => {
          calls += 1;
          return HttpResponse.json({
            request: {
              request_id: "r-1005",
              requester: "alex.lee@example.org",
              provider: "aws",
              account_id: "123456789012",
              account_name: "demo-prod",
              role: "ReadOnlyAccess",
              status: "grant_pending",
              justification: "Latency investigation",
              source: "web",
              created_at: "2026-08-08T06:30:00+00:00",
              approver: "admin@example.org",
              resolved_at: "2026-08-08T06:31:00+00:00",
              granted_at: null,
              expires_at: null,
              denial_reason: null,
            },
            audit_timeline: [],
          });
        }),
      );
      renderDetail("r-1005");
      await screen.findByRole("heading", { level: 1, name: /r-1005/ });
      expect(calls).toBe(1);

      await vi.advanceTimersByTimeAsync(10_000);
      await waitFor(() => expect(calls).toBe(2));
    });

    it("does not poll a terminal request (denied)", async () => {
      // r-1003 is fixture-`denied` — a TERMINAL status, so no interval should
      // ever be scheduled for it.
      renderDetail("r-1003");
      await screen.findByRole("heading", { level: 1, name: /r-1003/ });

      let calls = 0;
      server.use(
        http.get(`${API_BASE}/v1/requests/r-1003`, () => {
          calls += 1;
          return HttpResponse.json({
            request: {
              request_id: "r-1003",
              requester: "other@example.org",
              provider: "tencent",
              account_id: "200000000001",
              account_name: null,
              role: "AdminPermissions",
              status: "denied",
              justification: "Testing",
              source: "slack",
              created_at: "2026-08-06T08:00:00+00:00",
              approver: "admin@example.org",
              resolved_at: "2026-08-06T08:30:00+00:00",
              granted_at: null,
              expires_at: null,
              denial_reason: "Use the staging account for test traffic",
            },
            audit_timeline: [],
          });
        }),
      );

      await vi.advanceTimersByTimeAsync(30_000);
      expect(calls).toBe(0);
    });

    it("stops polling once the request settles to a terminal status", async () => {
      let calls = 0;
      server.use(
        http.get(`${API_BASE}/v1/requests/r-1005`, () => {
          calls += 1;
          return HttpResponse.json({
            request: {
              request_id: "r-1005",
              requester: "alex.lee@example.org",
              provider: "aws",
              account_id: "123456789012",
              account_name: "demo-prod",
              role: "ReadOnlyAccess",
              status: calls === 1 ? "grant_pending" : "approved",
              justification: "Latency investigation",
              source: "web",
              created_at: "2026-08-08T06:30:00+00:00",
              approver: "admin@example.org",
              resolved_at: "2026-08-08T06:31:00+00:00",
              granted_at: calls === 1 ? null : "2026-08-08T06:32:00+00:00",
              expires_at: null,
              denial_reason: null,
            },
            audit_timeline: [],
          });
        }),
      );
      renderDetail("r-1005");
      await screen.findByRole("heading", { level: 1, name: /r-1005/ });
      expect(calls).toBe(1);

      await vi.advanceTimersByTimeAsync(10_000);
      await waitFor(() => expect(calls).toBe(2));

      await vi.advanceTimersByTimeAsync(30_000);
      expect(calls).toBe(2);
    });
  });
});

describe("RequestDetailPage as a view-only role holder", () => {
  afterEach(() => setMockIdentity(ME_USER));
  it("shows the request with no action buttons", async () => {
    setMockIdentity(meWithPermissions({ requests: "read" }));
    renderApp(
      <Routes>
        <Route path="requests/:id" element={<RequestDetailPage />} />
      </Routes>,
      { route: "/requests/r-1001" },
    );
    expect(await screen.findByText("Investigating alert 44")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve|deny|revoke/i })).not.toBeInTheDocument();
  });
});

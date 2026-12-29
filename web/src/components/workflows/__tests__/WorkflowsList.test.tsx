// web/src/components/workflows/__tests__/WorkflowsList.test.tsx
//
// Task 11 — the ordered-rule list view for the /workflows admin page. Mirrors
// the ordered access-rules console's own test harness: MSW against the real
// hooks, so the transport, the query keys, and the invalidation all
// genuinely run.
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";

import { renderApp } from "../../../test/render";
import { server } from "../../../mocks/server";
import { API_BASE, setMockIdentity } from "../../../mocks/handlers";
import { ME_ADMIN, ME_USER, meWithPermissions } from "../../../mocks/data";
import { WorkflowsList } from "../WorkflowsList";
import type { Workflow } from "../../../api/types";

const WORKFLOWS: Workflow[] = [
  {
    workflow_id: "wf-1",
    name: "Auto-approve read-only",
    description: null,
    enabled: true,
    priority: 1,
    trigger: "request.created",
    conditions: { permissions_in: ["ReadOnly"], providers_in: ["aws"] },
    action: { auto_approve: true, duration_hours: 4 },
    created_by: "admin@example.org",
    created_at: "2026-08-01T00:00:00Z",
    updated_by: null,
    updated_at: null,
  },
  {
    workflow_id: "wf-2",
    name: "Auto-approve short billing requests",
    description: null,
    enabled: true,
    priority: 2,
    trigger: "request.created",
    conditions: { permissions_in: ["Billing"], requested_duration_lte: 2 },
    action: { auto_approve: true },
    created_by: "admin@example.org",
    created_at: "2026-08-02T00:00:00Z",
    updated_by: null,
    updated_at: null,
  },
  {
    workflow_id: "wf-3",
    name: "Disabled catch-all",
    description: null,
    enabled: false,
    priority: 3,
    trigger: "request.created",
    conditions: { providers_not_in: ["alicloud"] },
    action: { auto_approve: true },
    created_by: "admin@example.org",
    created_at: "2026-08-03T00:00:00Z",
    updated_by: null,
    updated_at: null,
  },
];

function installWorkflowRoutes(items: Workflow[] = WORKFLOWS) {
  server.use(
    http.get(`${API_BASE}/v1/workflows`, () => HttpResponse.json({ items, next_token: null })),
  );
}

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
beforeEach(() => {
  setMockIdentity(ME_ADMIN);
  installWorkflowRoutes();
});
afterEach(() => {
  server.events.removeAllListeners();
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

async function findWorkflowRows() {
  const table = await screen.findByRole("table", { name: /workflows/i });
  return within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
}

describe("WorkflowsList", () => {
  it("requests scope=all and offers the GovCloud provider condition", async () => {
    let scope: string | null = null;
    server.use(http.get(`${API_BASE}/v1/providers`, ({ request }) => {
      scope = new URL(request.url).searchParams.get("scope");
      return HttpResponse.json({ items: [
        { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
        { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
        { id: "aws", display_name: "AWS", family: "aws" },
        { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      ] });
    }));
    renderApp(<WorkflowsList />);
    await userEvent.click(await screen.findByRole("button", { name: /new workflow/i }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: /add condition/i }));
    expect(await within(dialog).findByLabelText("Providers")).toBeInTheDocument();
    expect(scope).toBe("all");
  });

  it("renders the shared ordered provider list with GitHub exactly once", async () => {
    server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      { id: "aws", display_name: "AWS", family: "aws" },
      { id: "github", display_name: "GitHub", family: "github" },
      { id: "github", display_name: "GitHub", family: "github" },
    ] })));
    renderApp(<WorkflowsList />);
    await userEvent.click(await screen.findByRole("button", { name: /new workflow/i }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: /add condition/i }));
    await userEvent.click(within(dialog).getByLabelText("Providers"));
    const providersSelect = within(dialog).getByLabelText<HTMLSelectElement>("Providers");
    await within(providersSelect).findByRole("option", { name: "aws-gov" });
    const ids = Array.from(providersSelect.options).map((option) => option.value);
    expect(ids).toEqual(["aws", "tencent", "alicloud", "aws-gov", "github"]);
    expect(within(providersSelect).getAllByRole("option", { name: "github" })).toHaveLength(1);
    // Team rules are written in the access rules only.
    expect(ids).not.toContain("github-team");
  });
  it("renders rules in priority order", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    expect(rows).toHaveLength(3);
    expect(rows[0]!.textContent).toContain("Auto-approve read-only");
    expect(rows[1]!.textContent).toContain("Auto-approve short billing requests");
    expect(rows[2]!.textContent).toContain("Disabled catch-all");
  });

  it("renders a condition chip per condition", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    // wf-1 has two conditions: permissions_in and providers_in.
    const row = rows[0]!;
    expect(within(row).getByText(/ReadOnly/)).toBeInTheDocument();
    expect(within(row).getByText(/aws/)).toBeInTheDocument();
  });

  it("renders the action summary as 'Approve · 4h'", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    expect(within(rows[0]!).getByText("Approve · 4h")).toBeInTheDocument();
  });

  it("renders 'Approve · original duration' when the action has no override", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    expect(within(rows[1]!).getByText("Approve · original duration")).toBeInTheDocument();
  });

  it("shows an empty state, not an error, when there are no workflows", async () => {
    installWorkflowRoutes([]);
    renderApp(<WorkflowsList />);
    expect(await screen.findByText(/no (approval )?workflows/i)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("moves a rule up and sends the full reordered id list", async () => {
    let seenBody: unknown = null;
    server.use(
      http.put(`${API_BASE}/v1/workflows/order`, async ({ request }) => {
        seenBody = await request.json();
        return HttpResponse.json({ items: WORKFLOWS, next_token: null });
      }),
    );
    const user = userEvent.setup();
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();

    // Move the LAST row (wf-3, priority 3) up past wf-2, NOT the second row.
    // A swap-adjacent-pair implementation and a "send the full list, but
    // rebuilt by re-sorting priority/id" implementation would both produce a
    // 3-element array -- the discriminating case is one where the array's
    // ORDER (not merely its length or its set of members) reveals which
    // implementation ran. Moving the bottom row up two ranks past the
    // *middle* one produces an order ([wf-1, wf-3, wf-2]) that a naive
    // "swap with the row directly above" implementation would NOT reach in
    // one click either -- so this also pins that the control moves the row
    // exactly one rank per click.
    await user.click(within(rows[2]!).getByRole("button", { name: /move up/i }));

    await waitFor(() => expect(seenBody).not.toBeNull());
    const sent = (seenBody as { workflow_ids: string[] }).workflow_ids;
    expect(sent).toHaveLength(WORKFLOWS.length);
    expect(sent).toEqual(["wf-1", "wf-3", "wf-2"]);
    // Not a priority-sorted or naive re-derived rebuild, which would still be
    // three elements but in the UNCHANGED original order.
    expect(sent).not.toEqual(["wf-1", "wf-2", "wf-3"]);
  });

  it("disables the up control on the first row and down on the last", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    expect(within(rows[0]!).getByRole("button", { name: /move up/i })).toBeDisabled();
    expect(within(rows[2]!).getByRole("button", { name: /move down/i })).toBeDisabled();
    // The middle row is unrestricted in both directions.
    expect(within(rows[1]!).getByRole("button", { name: /move up/i })).toBeEnabled();
    expect(within(rows[1]!).getByRole("button", { name: /move down/i })).toBeEnabled();
  });

  // A toggle that sends a partial body would clear the conditions -- PUT is a
  // full replace, and core.workflows rejects an empty conditions map, so a
  // partial body is either a 400 at best or (worse, if it validated) an
  // org-wide rule.
  it("toggles enabled through useUpdateWorkflow with the rest of the rule unchanged", async () => {
    let seenPath: string | null = null;
    let seenBody: unknown = null;
    server.use(
      http.put(`${API_BASE}/v1/workflows/:workflowId`, async ({ request, params }) => {
        seenPath = String(params.workflowId);
        seenBody = await request.json();
        return HttpResponse.json({ ...WORKFLOWS[0]!, enabled: false });
      }),
    );
    const user = userEvent.setup();
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();

    await user.click(within(rows[0]!).getByRole("switch", { name: /enabled/i }));

    await waitFor(() => expect(seenPath).toBe("wf-1"));
    expect(seenBody).toMatchObject({
      name: "Auto-approve read-only",
      priority: 1,
      conditions: { permissions_in: ["ReadOnly"], providers_in: ["aws"] },
      action: { auto_approve: true, duration_hours: 4 },
      enabled: false,
    });
  });

  // Regression: useUpdateWorkflow is ONE shared mutation for the whole list
  // (same as AutoApproveToggle's single mutation), so `isPending` can only
  // ever reflect the LATEST row toggled, never "some row is in flight". An
  // earlier draft kept the optimistic echo in a map keyed by workflow_id but
  // cleared the WHOLE map on `!isPending` -- which is fine ONLY because every
  // row's switch is also disabled while any toggle is in flight, so a second
  // click can never actually fire a second, overlapping mutate(). This test
  // pins that disabling, not a genuine overlap (the UI makes overlap
  // unreachable): while row 0's toggle is in flight, row 1's switch must
  // stay disabled AND keep showing row 1's own true (unrelated) value,
  // never row 0's optimistic one.
  it("disables every switch while a toggle is in flight, without corrupting an unrelated row's displayed value", async () => {
    let resolvePut: () => void = () => {};
    server.use(
      http.put(
        `${API_BASE}/v1/workflows/:workflowId`,
        () =>
          new Promise<Response>((resolve) => {
            resolvePut = () => resolve(HttpResponse.json({ ...WORKFLOWS[0]!, enabled: false }));
          }),
      ),
    );
    const user = userEvent.setup();
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();

    const row0Switch = within(rows[0]!).getByRole("switch", { name: /enabled/i });
    const row1Switch = within(rows[1]!).getByRole("switch", { name: /enabled/i });

    await user.click(row0Switch);
    await waitFor(() => expect(row0Switch).toBeDisabled());

    // Row 1's own switch is disabled too (the shared mutation can only track
    // one in-flight call), but its CHECKED state must still be its own true
    // server value (enabled -- wf-2 starts enabled), not row 0's optimistic
    // "now off" echo leaking across rows.
    expect(row1Switch).toBeDisabled();
    expect(row1Switch).toHaveAttribute("aria-checked", "true");

    resolvePut();
    await waitFor(() => expect(row0Switch).not.toBeDisabled());
    expect(row1Switch).not.toBeDisabled();
    expect(row1Switch).toHaveAttribute("aria-checked", "true");
  });

  it("asks for confirmation before deleting and does not delete on cancel", async () => {
    let deleted = false;
    server.use(
      http.delete(`${API_BASE}/v1/workflows/:workflowId`, () => {
        deleted = true;
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const user = userEvent.setup();
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();

    await user.click(within(rows[0]!).getByRole("button", { name: /delete/i }));
    const dialog = await screen.findByRole("dialog");
    expect(deleted).toBe(false);

    await user.click(within(dialog).getByRole("button", { name: /cancel/i }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(deleted).toBe(false);
  });

  it("renders a disabled rule visibly differently from an enabled one", async () => {
    renderApp(<WorkflowsList />);
    const rows = await findWorkflowRows();
    const enabledRow = rows[0]!;
    const disabledRow = rows[2]!;
    // Whatever the exact visual mechanism, the two rows' class lists must
    // differ -- a disabled rule that renders identically to an enabled one is
    // indistinguishable to the admin reading the table.
    expect(enabledRow.className).not.toEqual(disabledRow.className);
  });

  it("shows the error state when the list fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/workflows`, () =>
        HttpResponse.json(
          { code: "core_error", message: "workflows unavailable", request_id: "req-mock" },
          { status: 500 },
        ),
      ),
    );
    renderApp(<WorkflowsList />);
    expect(await screen.findByText(/workflows unavailable/i)).toBeInTheDocument();
  });

  it("renders skeletons while loading", async () => {
    server.use(
      http.get(`${API_BASE}/v1/workflows`, async () => {
        await delay(50);
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    const { container } = renderApp(<WorkflowsList />);
    await waitFor(() =>
      expect(container.querySelector('[aria-busy="true"]')).toBeInTheDocument(),
    );
  });
});

describe("the account condition picker's dependency query must not fail silently", () => {
  /**
   * Same defect as the deleted per-permission policy table's (live bug 2026-08-19): this list
   * built `accountOptions` from `accounts.data ?? []` with no `isError`/
   * `isPending` gate, so a failed accounts fetch became an EMPTY account list
   * inside the dialog's `account_ids_in` / `account_ids_not_in` rows. Under the
   * account search box that reads as "no account matches", not "the list is
   * broken". `permissions` was already gated here for the same reason.
   */
  it("disables New workflow once the accounts query has settled in error", async () => {
    server.use(
      http.get(`${API_BASE}/v1/accounts`, () =>
        HttpResponse.json({ code: "internal", message: "boom" }, { status: 500 }),
      ),
    );
    renderApp(<WorkflowsList />);

    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent(
        /account list could not be loaded/i,
      ),
    );
    expect(screen.getByRole("button", { name: /new workflow/i })).toBeDisabled();
  });

  it("keeps New workflow enabled when accounts load fine", async () => {
    renderApp(<WorkflowsList />);
    const button = await screen.findByRole("button", { name: /new workflow/i });
    await waitFor(() => expect(button).not.toBeDisabled());
  });
});

describe("WorkflowsList as a view-only role holder", () => {
  it("renders the rules with no way to change them", async () => {
    setMockIdentity(meWithPermissions({ workflows: "read" }));
    const writes: string[] = [];
    server.events.on("request:start", ({ request }) => {
      if (request.method !== "GET") writes.push(request.method);
    });
    renderApp(<WorkflowsList />);

    const rows = await findWorkflowRows();
    expect(rows).toHaveLength(3);
    expect(screen.getByText("Auto-approve read-only")).toBeInTheDocument();
    expect(screen.getByText("permissions: ReadOnly")).toBeInTheDocument();
    for (const name of [/new workflow/i, /^edit$/i, /^delete$/i, /move up/i, /move down/i]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
    expect(within(rows[0]!).getByText("On")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("Off")).toBeInTheDocument();
    expect(writes).toEqual([]);
  });

  function recordUrls(): string[] {
    const urls: string[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      urls.push(url.pathname + url.search);
    });
    return urls;
  }

  it("refuses an audit-only viewer without requesting the list or its lookups", async () => {
    // The stock handlers, not the suite's always-200 list: a request would 403.
    server.resetHandlers();
    setMockIdentity(meWithPermissions({ audit: "read" }));
    const urls = recordUrls();
    renderApp(<WorkflowsList />);

    const refusal = await screen.findByTestId("workflows-refused");
    expect(refusal).toHaveTextContent(/workflows view/i);
    expect(refusal).toHaveTextContent(/an administrator can grant it/i);
    await act(async () => {});
    for (const url of [
      "/v1/workflows",
      "/v1/scim/groups",
      "/v1/admin/permissions",
      "/v1/providers?scope=all",
    ]) {
      expect(urls).not.toContain(url);
    }
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows a busy state, not a refusal, while identity is pending", async () => {
    server.use(http.get(`${API_BASE}/v1/me`, () => delay("infinite")));
    const urls = recordUrls();
    const { container } = renderApp(<WorkflowsList />);

    await waitFor(() => expect(urls).toContain("/v1/me"));
    expect(container.querySelector('[aria-busy="true"]')).not.toBeNull();
    expect(screen.queryByTestId("workflows-refused")).not.toBeInTheDocument();
    expect(urls).not.toContain("/v1/workflows");
  });

  it("shows the identity error, not a refusal or an endless load, when /v1/me fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Identity is unavailable", request_id: "r" },
          { status: 500 },
        ),
      ),
    );
    const urls = recordUrls();
    const { container } = renderApp(<WorkflowsList />);

    expect(await screen.findByText("Identity is unavailable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /try again/i })).toBeInTheDocument();
    expect(container.querySelector('[aria-busy="true"]')).toBeNull();
    expect(screen.queryByTestId("workflows-refused")).not.toBeInTheDocument();
    expect(urls).not.toContain("/v1/workflows");
  });
});

describe("WorkflowsList as a workflows editor", () => {
  it("offers every control, and loads the lookups the builder needs", async () => {
    server.resetHandlers();
    setMockIdentity(meWithPermissions({ workflows: "edit" }));
    const answered: string[] = [];
    server.events.on("response:mocked", ({ request, response }) => {
      answered.push(`${response.status} ${new URL(request.url).pathname}`);
    });
    renderApp(<WorkflowsList />);

    await waitFor(() => {
      for (const path of ["/v1/scim/groups", "/v1/admin/permissions", "/v1/accounts", "/v1/providers"]) {
        expect(answered).toContain(`200 ${path}`);
      }
    });
    expect(answered.filter((line) => !line.startsWith("200 "))).toEqual([]);
    await userEvent.click(await screen.findByRole("button", { name: /new workflow/i }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    for (const name of [/^edit$/i, /^delete$/i, /move up/i, /move down/i]) {
      expect(screen.getAllByRole("button", { name }).length).toBeGreaterThan(0);
    }
    expect(screen.getAllByRole("switch").length).toBeGreaterThan(0);
  });

  it("keeps an open form when a /v1/me refetch fails", async () => {
    setMockIdentity(meWithPermissions({ workflows: "edit" }));
    const { queryClient } = renderApp(<WorkflowsList />);
    await userEvent.click(await screen.findByRole("button", { name: /new workflow/i }));
    await userEvent.type(within(await screen.findByRole("dialog")).getByLabelText(/^name/i), "Half typed");

    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json(
          { code: "internal_error", message: "Identity is unavailable", request_id: "r" },
          { status: 500 },
        ),
      ),
    );
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      // TanStack notifies observers on a timer; without this the page has not
      // re-rendered yet and the assertion below would pass whatever it did.
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(queryClient.getQueryState(["me"])?.status).toBe("error");
    expect(within(screen.getByRole("dialog")).getByLabelText(/^name/i)).toHaveValue("Half typed");
  });
});

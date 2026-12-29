// web/src/pages/McpPage.test.tsx
//
// McpPage is the console's only STATIC page: it issues no request and has no
// loading, empty, or error branch. So the tests worth having here are not the
// usual four-state matrix — they are the two facts that can silently rot:
//
//  1. The endpoint is DERIVED from runtime config, never a literal. A baked
//     URL would still render correctly in dev and point every environment at
//     production, and no existing test would notice. `readonly-guard`'s
//     external-origin rule catches a literal `https://host.tld` in source, but
//     it cannot catch a hardcoded origin that happens to be allowlisted, nor
//     tell whether the value the page shows came from config at all.
//  2. The page is reachable by a NON-ADMIN. Everything else this page
//     documents is for the people least likely to be admins, and the sidebar's
//     three other entries are all `adminOnly` — so "add adminOnly by reflex"
//     is a live failure mode with no other test standing against it.
import { describe, expect, it } from "vitest";
import { render, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { McpPage } from "./McpPage";
import { renderApp } from "../test/render";
import { ApiTestProvider } from "../api/ApiProvider";
import { ApiClient } from "../api/client";
import { API_BASE } from "../mocks/handlers";

describe("McpPage", () => {
  it("renders the MCP endpoint derived from the configured API base URL", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });

    // The literal the page must NOT contain is the production host; what it
    // must contain is whatever origin the app was configured with. Asserting
    // against `API_BASE` (the harness's configured origin) is what makes this
    // a test of derivation rather than of a string.
    expect(within(container).getAllByText(`${API_BASE}/mcp`).length).toBeGreaterThan(0);
  });

  it("renders a same-origin deployment rather than throwing", () => {
    // REGRESSION. `apiBaseUrl: "/"` in config.json is a legitimate same-origin
    // deployment: it passes `require_`'s non-empty check in config/runtime.ts
    // and is then collapsed to "" by the trailing-slash strip. Every other page
    // keeps working on "" — `"" + "/v1/..."` is a valid relative URL — so a
    // falsy check in `useApiBaseUrl` made THIS page the only casualty, throwing
    // "must be used within ApiProvider" about a provider that was correctly
    // wired. With no error boundary in web/src, that white-screened the shell.
    const client = new ApiClient({ baseUrl: "", getAccessToken: () => null });
    const { container } = render(
      <MemoryRouter initialEntries={["/mcp"]}>
        <QueryClientProvider client={new QueryClient()}>
          <ApiTestProvider client={client} apiBaseUrl="">
            <McpPage />
          </ApiTestProvider>
        </QueryClientProvider>
      </MemoryRouter>,
    );

    expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
    // The endpoint degrades to the relative "/mcp", which is correct for a
    // same-origin deployment and still copy-pasteable against that origin.
    expect(within(container).getByTestId("mcp-cli-command").textContent).toContain("/mcp");
  });

  it("puts the derived endpoint inside the CLI add command", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });

    // The command is the thing a user actually copies. A page that showed the
    // right endpoint in the "Endpoint" block but a stale one in the command
    // would be worse than one that got both wrong, because only one of them
    // gets pasted into a terminal.
    const command = within(container).getByTestId("mcp-cli-command");
    expect(command.textContent).toContain(`${API_BASE}/mcp`);
    expect(command.textContent).toContain("claude mcp add");
  });

  it("copies the endpoint to the clipboard", async () => {
    const user = userEvent.setup();
    const { container } = renderApp(<McpPage />, { route: "/mcp" });

    await user.click(within(container).getByRole("button", { name: /copy endpoint/i }));

    // userEvent.setup() installs a clipboard stub, so this reads back what the
    // handler actually wrote rather than trusting the button's label flip.
    expect(await navigator.clipboard.readText()).toBe(`${API_BASE}/mcp`);

    // The ACCESSIBLE NAME must move, not just the visible text. An earlier
    // version of this test re-queried by /copy endpoint/i after the click and
    // passed — but only because a static aria-label pinned the name in place,
    // meaning the assertion certified the very bug it should have caught. The
    // old name must be GONE for this to pass now.
    expect(
      await within(container).findByRole("button", { name: /endpoint copied/i }),
    ).toHaveTextContent("Copied");
    expect(
      within(container).queryByRole("button", { name: /copy endpoint/i }),
    ).not.toBeInTheDocument();

    // And the confirmation is announced even when focus is elsewhere. There is
    // one live region PER copyable value and both are present from first paint
    // (a region inserted at the moment of the update is unreliably announced),
    // so exactly one of them must now carry the message and the rest stay
    // silent — a page that announced "Command copied" here would be worse than
    // one that announced nothing.
    const announced = within(container)
      .getAllByRole("status")
      .map((el) => el.textContent?.trim())
      .filter(Boolean);
    expect(announced).toEqual(["Endpoint copied"]);
  });

  it("copies the CLI command to the clipboard", async () => {
    const user = userEvent.setup();
    const { container } = renderApp(<McpPage />, { route: "/mcp" });

    await user.click(within(container).getByRole("button", { name: /copy command/i }));

    expect(await navigator.clipboard.readText()).toContain("claude mcp add");
    expect(await navigator.clipboard.readText()).toContain(`${API_BASE}/mcp`);

    // Same accessible-name and live-region contract as the endpoint button, and
    // asserted per-instance: the two buttons share one component, so a state
    // flag hoisted out of it would announce both at once and only a
    // per-instance assertion catches that.
    await within(container).findByRole("button", { name: /command copied/i });
    const announced = within(container)
      .getAllByRole("status")
      .map((el) => el.textContent?.trim())
      .filter(Boolean);
    expect(announced).toEqual(["Command copied"]);
  });

  it("documents every tool the MCP server exposes", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    const table = within(container).getByRole("table", { name: /tools/i });

    // The seven tools registered in src/api/mcp_tools.py's `register`. Listed
    // by name rather than counted, so a tool added to the server and forgotten
    // here fails on the specific missing name.
    for (const tool of [
      "request_access",
      "get_request_status",
      "list_my_access",
      "list_accounts",
      "list_roles",
      "approve_request",
      "deny_request",
    ]) {
      expect(within(table).getByText(tool)).toBeInTheDocument();
    }
  });

  it("lists the six GitHub tools with the person-only and Slack-approval notes", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    const table = within(container).getByRole("table", { name: /tools/i });

    // The names in src/core/github_mcp_contract.py, which the boundary
    // and the API's stubs both publish.
    for (const tool of [
      "list_github_repositories",
      "request_github_access",
      "list_my_github_requests",
      "get_github_request_status",
      "list_github_teams",
      "request_github_team_access",
    ]) {
      const row = within(table).getByText(tool).closest("tr");
      expect(row).not.toBeNull();
      expect(row!.textContent).toMatch(/own signed-in connector/i);
      expect(row!.textContent).toMatch(/not an API key or agent token/i);
    }

    const request = within(table).getByText("request_github_access").closest("tr");
    expect(request!.textContent).toMatch(/waits for Slack approval/i);
    expect(request!.textContent).toMatch(/unless you are an approver/i);
    expect(request!.textContent).toMatch(/ruleset/i);
  });

  it("says that every team request waits for another person", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    const table = within(container).getByRole("table", { name: /tools/i });

    const request = within(table).getByText("request_github_team_access").closest("tr");
    expect(request!.textContent).toMatch(/every team request waits for another person/i);
    expect(request!.textContent).toMatch(/approvers included/i);
  });

  it("marks the admin-only tools as admin-only", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    const table = within(container).getByRole("table", { name: /tools/i });

    // The approve/deny rows must say who can call them. A user reading a flat
    // list of seven tools and getting `not_authorized` on two of them has been
    // documented at, not informed.
    for (const tool of ["approve_request", "deny_request"]) {
      const row = within(table).getByText(tool).closest("tr");
      expect(row).not.toBeNull();
      expect(row!.textContent).toMatch(/admin/i);
    }
  });

  // NO jsdom test guards the "cloud-access ." gap the screenshot pass found,
  // and that is deliberate: no jsdom test CAN. The DOM was already correct
  // (`...</code>.`, no whitespace node — confirmed by dumping innerHTML in a
  // real browser); the gap was the code span's own `px-1.5` standing the
  // period 6px off the last glyph. A text assertion cannot see padding, and
  // the obvious `not.toMatch(/\s+[.,;:]/)` passed with the defect present —
  // written, tested against the bug, and deleted rather than kept as a test
  // that certifies nothing. e2e/screenshots.spec.ts is the only real guard.

  it("renders exactly one h1", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    expect(within(container).getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  it("describes each failure in terms a user can act on", () => {
    const { container } = renderApp(<McpPage />, { route: "/mcp" });
    const text = container.textContent ?? "";

    // The page names all five known failures — a user hitting one needs to know
    // it is not their fault — but describes them by SYMPTOM and next step, never
    // by the server-side mechanism. The operator-side diagnosis for the same
    // symptoms (which config key is unset, which header is built from it, what
    // exactly failed to verify) stays in docs/mcp.md, behind repo access.
    //
    // This is the assertion the obvious version of this test could not make:
    // checking for absent DynamoDB table names and SSM paths passes vacuously,
    // because nobody re-adds the operator half as table names — they re-add it
    // as prose, and prose is what these patterns catch.
    expect(text).not.toMatch(/api_base_url|WWW-Authenticate|ID token|SSM|Parameter Store/i);

    // The second family: infrastructure IDENTIFIERS. Matched by shape rather
    // than by an enumerated denylist — `CloudAccess-*` covers every table, and
    // the credential prefixes cover every token type — so a NEW table or token
    // kind is caught without this list being maintained. Checked over innerHTML,
    // not textContent: an identifier pasted into a title or aria-label is just
    // as published as one in a paragraph, and textContent cannot see it.
    const markup = container.innerHTML;
    for (const pattern of [
      /CloudAccess-[A-Za-z]/, // DynamoDB table names
      /admin_users/,
      /\bcab_|\bmat_|\bmrt_|\bmcpc_|\bscim_[A-Za-z0-9]/, // credential prefixes
      /\/cloud-access-bot\//, // SSM parameter paths
    ]) {
      expect(markup, `operator identifier matching ${pattern} must not ship`).not.toMatch(pattern);
    }
  });
});

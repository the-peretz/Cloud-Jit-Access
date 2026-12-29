// web/src/components/layout/AppShell.test.tsx
//
// The shell's contract is mostly an accessibility contract: a skip link, a
// focusable main landmark, a named nav, and focus that follows client-side
// navigation. It also gates the Audit link — `GET /v1/audit`
// admits admins and `audit` viewers and 403s everyone else, so showing the link
// to anyone else advertises a dead end.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useSearchParams } from "react-router";
import { server } from "../../mocks/server";
import { setMockIdentity } from "../../mocks/handlers";
import { http, HttpResponse, delay } from "msw";
import { API_BASE } from "../../mocks/handlers";
import {
  meWithPermissions,
  ME_ADMIN,
  ME_ADMIN_SANDBOX,
  ME_USER,
  ME_USER_SANDBOX,
} from "../../mocks/data";
import { renderApp } from "../../test/render";
import { AppShell } from "./AppShell";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  // `identity` is module-level mutable state in the handlers; leaving it as
  // admin would silently change what every later test sees.
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

/** The shell with enough routes mounted to exercise navigation. */
function shell(route: string) {
  return renderApp(
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<h1>Home</h1>} />
        <Route path="requests" element={<h1>Requests</h1>} />
        <Route path="sandbox" element={<h1>My sandbox page</h1>} />
        <Route path="sandbox/request" element={<h1>Request page</h1>} />
      </Route>
    </Routes>,
    { route },
  );
}

describe("AppShell", () => {
  it("exposes a named primary navigation", async () => {
    shell("/");
    expect(await screen.findByRole("navigation", { name: "Primary" })).toBeInTheDocument();
  });

  it("renders a skip link targeting the main landmark", () => {
    shell("/");
    const skip = screen.getByRole("link", { name: /skip to main content/i });
    expect(skip).toHaveAttribute("href", "#main-content");
    // It must come first in DOM order to be the first tab stop.
    expect(document.body.textContent?.trim().startsWith("Skip to main content")).toBe(true);
  });

  it("gives main a focusable id matching the skip link target", () => {
    shell("/");
    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main-content");
    expect(main).toHaveAttribute("tabindex", "-1");
  });

  it("marks only the active link with aria-current", async () => {
    shell("/requests");
    const requests = await screen.findByRole("link", { name: "Requests" });
    expect(requests).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Home" })).not.toHaveAttribute("aria-current");
  });

  it("shows the signed-in email", async () => {
    // Identity now streams from GET /v1/me (useMe()), never from the auth
    // context, so the sidebar footer is empty on the first render and fills
    // in once the query resolves.
    shell("/");
    expect(await screen.findByText("alex.lee@example.org")).toBeInTheDocument();
  });

  it("moves focus to main on navigation", async () => {
    shell("/");
    await userEvent.click(screen.getByRole("link", { name: "Requests" }));
    // Without this, a keyboard or screen-reader user stays parked on the nav
    // link while the entire page content has changed underneath them.
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("main")));
  });

  describe("audit link visibility", () => {
    it("shows nine nav items including Platform and Identity & access to an admin", async () => {
      setMockIdentity(ME_ADMIN);
      shell("/");
      expect(await screen.findByRole("link", { name: "Audit log" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Platform" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Identity & access" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Settings" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Workflows" })).toBeInTheDocument();
      const nav = screen.getByRole("navigation", { name: "Primary" });
      expect(within(nav).getAllByRole("link")).toHaveLength(9);
    });

    it("hides Audit log, Settings and Workflows from a non-admin", async () => {
      setMockIdentity(ME_USER);
      shell("/");
      // Wait for the identity query to settle so this is not merely asserting
      // the loading state, where the items are omitted anyway.
      await screen.findByRole("link", { name: "Home" });
      await waitFor(() => {
        const nav = screen.getByRole("navigation", { name: "Primary" });
        expect(within(nav).getAllByRole("link")).toHaveLength(4);
      });
      expect(screen.queryByRole("link", { name: "Audit log" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Platform" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Identity & access" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Settings" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Workflows" })).not.toBeInTheDocument();
    });

    it("shows Settings to a role holder but not Audit log or Workflows", async () => {
      setMockIdentity(meWithPermissions({ scim_tokens: "read" }));
      shell("/");
      const nav = await screen.findByRole("navigation", { name: "Primary" });
      expect(await within(nav).findByRole("link", { name: "Settings" })).toBeInTheDocument();
      expect(within(nav).queryByRole("link", { name: "Audit log" })).not.toBeInTheDocument();
      expect(within(nav).queryByRole("link", { name: "Workflows" })).not.toBeInTheDocument();
    });

    it("shows a viewer exactly the pages granted, without Settings or the ADMIN badge", async () => {
      setMockIdentity(meWithPermissions({ audit: "read", workflows: "read" }));
      shell("/");
      const nav = await screen.findByRole("navigation", { name: "Primary" });
      expect(await within(nav).findByRole("link", { name: "Audit log" })).toBeInTheDocument();
      expect(within(nav).getByRole("link", { name: "Workflows" })).toBeInTheDocument();
      expect(within(nav).queryByRole("link", { name: "Settings" })).not.toBeInTheDocument();
      expect(screen.queryByText(/ADMIN · SSO/)).not.toBeInTheDocument();
    });

    it.each([
      ["audit", ["Audit log"]],
      ["workflows", ["Workflows"]],
      ["sandboxes", ["All sandboxes"]],
      ["requests", []],
    ] as const)("shows only the %s link for that view area", async (area, links) => {
      setMockIdentity({ ...meWithPermissions({ [area]: "read" }), sandbox: ME_USER_SANDBOX.sandbox! });
      shell("/");
      await screen.findByText(ME_USER.email);
      const nav = screen.getByRole("navigation", { name: "Primary" });
      await within(nav).findByRole("link", { name: "My sandbox" });
      for (const name of ["Audit log", "Workflows", "All sandboxes", "Settings"]) {
        expect(within(nav).queryAllByRole("link", { name })).toHaveLength(
          (links as readonly string[]).includes(name) ? 1 : 0,
        );
      }
    });

    it("hides All sandboxes from a sandboxes viewer while the section is not visible", async () => {
      setMockIdentity(meWithPermissions({ sandboxes: "read" }));
      shell("/");
      await screen.findByText(ME_USER.email);
      expect(screen.queryByRole("link", { name: "All sandboxes" })).not.toBeInTheDocument();
    });

    // The counts above would still pass if "AI access" were made adminOnly and
    // some other item lost its gate. This pins the specific fact that matters:
    // the MCP documentation reaches the non-admins who need it most.
    it("shows AI access to a non-admin", async () => {
      setMockIdentity(ME_USER);
      shell("/");
      await screen.findByRole("link", { name: "Home" });
      expect(screen.getByRole("link", { name: "AI access" })).toBeInTheDocument();
    });

    it("omits Audit log, Settings and Workflows while the identity is still loading", () => {
      // Never flash the link and then retract it: an item that appears and
      // vanishes is worse than one that arrives a beat late.
      shell("/");
      expect(screen.queryByRole("link", { name: "Audit log" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Settings" })).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Workflows" })).not.toBeInTheDocument();
    });
  });

  describe("sandbox section", () => {
    const SANDBOX_LINKS = ["Request a sandbox", "My sandbox", "All sandboxes"];

    function expectNoSandboxGroup() {
      expect(screen.queryByText("Sandbox")).not.toBeInTheDocument();
      for (const name of SANDBOX_LINKS) {
        expect(screen.queryByRole("link", { name })).not.toBeInTheDocument();
      }
    }

    it("test_sandbox_group_hidden_while_me_loading_and_on_error", async () => {
      // Loading: /v1/me never answers, so the group must not flash in.
      setMockIdentity(ME_ADMIN_SANDBOX);
      server.use(
        http.get(`${API_BASE}/v1/me`, async () => {
          await delay("infinite");
          return HttpResponse.json(ME_ADMIN_SANDBOX);
        }),
      );
      const loading = shell("/");
      expect(screen.getByRole("link", { name: "Home" })).toBeInTheDocument();
      expectNoSandboxGroup();
      loading.unmount();

      // Error: a failed identity lookup is not "flag on" either.
      server.use(
        http.get(`${API_BASE}/v1/me`, () =>
          HttpResponse.json({ code: "internal", message: "boom" }, { status: 500 }),
        ),
      );
      const failed = shell("/");
      await waitFor(() => expect(failed.queryClient.getQueryState(["me"])?.status).toBe("error"));
      expectNoSandboxGroup();
    });

    it("test_flag_off_keeps_existing_link_counts", async () => {
      setMockIdentity(ME_ADMIN);
      const admin = shell("/");
      await screen.findByRole("link", { name: "Audit log" });
      expect(within(screen.getByRole("navigation", { name: "Primary" })).getAllByRole("link")).toHaveLength(9);
      expectNoSandboxGroup();
      admin.unmount();

      setMockIdentity(ME_USER);
      shell("/");
      await screen.findByRole("link", { name: "Home" });
      await waitFor(() => {
        const nav = screen.getByRole("navigation", { name: "Primary" });
        expect(within(nav).getAllByRole("link")).toHaveLength(4);
      });
      expectNoSandboxGroup();
    });

    it("test_flag_on_shows_group_with_eyebrows", async () => {
      setMockIdentity(ME_ADMIN_SANDBOX);
      const admin = shell("/");
      await screen.findByRole("link", { name: "All sandboxes" });
      let nav = screen.getByRole("navigation", { name: "Primary" });
      expect(within(nav).getAllByRole("link")).toHaveLength(12);
      for (const eyebrow of ["Access", "Sandbox", "Admin"]) {
        expect(within(nav).getByText(eyebrow)).toBeInTheDocument();
      }
      // Group order is part of the contract: Access, Sandbox, then Admin.
      const labels = within(nav)
        .getAllByRole("link")
        .map((a) => a.textContent);
      expect(labels).toEqual([
        "Home",
        "Requests",
        "Explorer",
        "AI access",
        "Request a sandbox",
        "My sandbox",
        "All sandboxes",
        "Audit log",
        "Identity & access",
        "Platform",
        "Settings",
        "Workflows",
      ]);
      admin.unmount();

      // A non-admin gets the Sandbox group but neither the admin list nor
      // the Admin eyebrow, which would head an empty group.
      setMockIdentity(ME_USER_SANDBOX);
      shell("/");
      await screen.findByRole("link", { name: "My sandbox" });
      nav = screen.getByRole("navigation", { name: "Primary" });
      expect(within(nav).getAllByRole("link")).toHaveLength(6);
      expect(within(nav).getByText("Sandbox")).toBeInTheDocument();
      expect(within(nav).queryByText("Admin")).not.toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "All sandboxes" })).not.toBeInTheDocument();
    });

    it("test_my_sandbox_link_not_active_on_request_page", async () => {
      setMockIdentity(ME_USER_SANDBOX);
      shell("/sandbox/request");
      const request = await screen.findByRole("link", { name: "Request a sandbox" });
      expect(request).toHaveAttribute("aria-current", "page");
      // `end` on /sandbox: without it My sandbox prefix-matches this path.
      expect(screen.getByRole("link", { name: "My sandbox" })).not.toHaveAttribute("aria-current");
    });

    it("lights My sandbox on /sandbox itself", async () => {
      setMockIdentity(ME_USER_SANDBOX);
      shell("/sandbox");
      expect(await screen.findByRole("link", { name: "My sandbox" })).toHaveAttribute(
        "aria-current",
        "page",
      );
      expect(screen.getByRole("link", { name: "Request a sandbox" })).not.toHaveAttribute(
        "aria-current",
      );
    });
  });

  /**
   * A crashed page must not take the console with it.
   *
   * The boundary itself is unit-tested in ErrorBoundary.test.tsx. What can only
   * be tested HERE is the composition: that the Sidebar renders above the
   * boundary and that a real navigation actually recovers the routed content.
   */
  describe("a page that throws", () => {
    /** Throws on render, standing in for any of web/src's provider-wiring guards. */
    function Boom(): React.ReactNode {
      throw new Error("useApiBaseUrl must be used within ApiProvider");
    }

    /** The shell with a deliberately broken route mounted alongside a healthy one. */
    function shellWithBrokenRoute(route: string) {
      return renderApp(
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<h1>Home</h1>} />
            <Route path="requests" element={<h1>Requests</h1>} />
            <Route path="explorer" element={<Boom />} />
          </Route>
        </Routes>,
        { route },
      );
    }

    let errorSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
      // React reports a caught render error through console.error regardless of
      // the boundary handling it, and componentDidCatch logs deliberately on top
      // of that. Silenced so expected noise cannot bury a real failure.
      errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    });

    afterEach(() => {
      errorSpy.mockRestore();
    });

    it("keeps the shell usable and recovers when the user navigates away", async () => {
      setMockIdentity(ME_USER);
      shellWithBrokenRoute("/explorer");

      // The page is replaced by the fallback, not the whole app.
      expect(screen.getByRole("alert")).toBeInTheDocument();
      // The nav is still THERE...
      const requests = await screen.findByRole("link", { name: "Requests" });

      // ...and still WORKS, which is the assertion that matters. React error
      // boundaries latch: asserting only that the sidebar is in the DOM would
      // pass against a boundary stuck in its fallback forever, where every link
      // is present but dead. Clicking through and finding the other page's <h1>
      // is what proves recovery.
      await userEvent.click(requests);

      expect(screen.getByRole("heading", { level: 1, name: "Requests" })).toBeInTheDocument();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });

    it("recovers when only the query string changes", async () => {
      // REGRESSION. Requests, Explorer and Audit keep every filter and
      // pagination cursor in the QUERY STRING (`setSearchParams(next, { replace:
      // true })`), so changing a filter moves `search` and leaves `pathname`
      // alone. Keyed on the pathname only, a crash outlived a filter change that
      // would have rendered fine — and because the filter bar is itself inside
      // the fallback's place, no control was left to try again with. The user was
      // stuck until they clicked a different nav item.
      setMockIdentity(ME_USER);

      // `crash` in the query string is what the route throws on, so flipping it
      // stands in for any filter change: same pathname, different search.
      function MaybeBoom() {
        const [params] = useSearchParams();
        if (params.get("crash") === "1") throw new Error("boom");
        return <h1>Explorer</h1>;
      }

      renderApp(
        <Routes>
          <Route element={<AppShell />}>
            <Route path="explorer" element={<MaybeBoom />} />
          </Route>
        </Routes>,
        { route: "/explorer?crash=1" },
      );

      expect(screen.getByRole("alert")).toBeInTheDocument();

      // A same-pathname, different-search navigation — exactly what changing a
      // filter does.
      await userEvent.click(screen.getByRole("link", { name: "Explorer" }));

      expect(screen.getByRole("heading", { level: 1, name: "Explorer" })).toBeInTheDocument();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });

    it("does not put the raw error message on screen", () => {
      setMockIdentity(ME_USER);
      shellWithBrokenRoute("/explorer");

      // The thrown text is a developer string about provider wiring. It belongs
      // in the console (asserted in ErrorBoundary.test.tsx), never in the UI.
      expect(screen.queryByText(/must be used within ApiProvider/)).not.toBeInTheDocument();
    });

    it("renders the routed page normally when nothing throws", async () => {
      setMockIdentity(ME_USER);
      shellWithBrokenRoute("/");

      // Liveness: the three cases above are only meaningful if this harness
      // renders a healthy route healthily — a boundary that always showed its
      // fallback would pass the two assertions above for the wrong reason.
      expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });
  });
});

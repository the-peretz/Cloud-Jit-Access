// web/src/components/settings/__tests__/RolesSection.test.tsx
//
// The Roles section on the admin Settings page, against the mock backend that
// enforces the real /v1/console-roles contract.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";

import { renderApp } from "../../../test/render";
import { server } from "../../../mocks/server";
import { API_BASE, setConsoleRolesEnabled, setMockIdentity } from "../../../mocks/handlers";
import { CONSOLE_ROLES_DOC, ME_ADMIN, ME_USER, meWithPermissions } from "../../../mocks/data";
import { RolesSection } from "../RolesSection";
import { SettingsPage } from "../../../pages/Settings";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
beforeEach(() => setMockIdentity(ME_ADMIN));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

/** Capture PUT bodies without changing the mock's behaviour. */
function capturePuts() {
  const bodies: unknown[] = [];
  server.use(
    http.put(`${API_BASE}/v1/console-roles`, async ({ request }) => {
      bodies.push(await request.clone().json());
      return undefined; // fall through to the mock handler
    }),
  );
  return bodies;
}

describe("RolesSection", () => {
  it("lists roles with people counts and levels", async () => {
    renderApp(<RolesSection />);
    expect(await screen.findByRole("heading", { name: "Roles" })).toBeInTheDocument();
    const row = (await screen.findByText("Key admins")).closest("tr") as HTMLElement;
    expect(within(row).getByText("1 person")).toBeInTheDocument();
    expect(within(row).getByText(/API keys: Edit/)).toBeInTheDocument();
    expect(within(row).getByText(/Access rules: Read/)).toBeInTheDocument();
    expect(
      screen.getByText(/Full admins \(managed outside the console\): 1 person/),
    ).toBeInTheDocument();
  });

  it("is hidden when the feature is disabled", async () => {
    setConsoleRolesEnabled(false);
    let requested = false;
    server.events.on("response:mocked", ({ request }) => {
      if (request.url.endsWith("/v1/console-roles")) requested = true;
    });
    const { container } = renderApp(<RolesSection />);
    await waitFor(() => expect(requested).toBe(true));
    await waitFor(() => expect(container.querySelector("[aria-busy]")).toBeNull());
    expect(screen.queryByRole("heading", { name: "Roles" })).toBeNull();
    server.events.removeAllListeners();
  });

  it("shows an error state for any other error", async () => {
    server.use(
      http.get(`${API_BASE}/v1/console-roles`, () =>
        HttpResponse.json({ code: "internal", message: "boom" }, { status: 500 }),
      ),
    );
    renderApp(<RolesSection />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });

  it("saves the whole list with the loaded version", async () => {
    const bodies = capturePuts();
    const user = userEvent.setup();
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "Auditors");
    await user.click(within(screen.getByRole("group", { name: /access rules/i })).getByRole("radio", { name: /read/i }));
    await user.type(screen.getByLabelText(/add email/i), "Dana@Example.com{Enter}");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      version: CONSOLE_ROLES_DOC.version,
      roles: [
        CONSOLE_ROLES_DOC.roles[0],
        {
          id: "auditors",
          name: "Auditors",
          description: "",
          permissions: { rules: "read" },
          members: ["dana@example.com"],
        },
      ],
    });
  });

  it("shows the conflict state on 409 and reloads", async () => {
    const user = userEvent.setup();
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    server.use(
      http.put(`${API_BASE}/v1/console-roles`, () =>
        HttpResponse.json({ code: "conflict", message: "stale" }, { status: 409 }),
      ),
    );
    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "Auditors");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/someone else saved a newer version/i);
    await user.click(within(alert).getByRole("button", { name: /reload/i }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(screen.queryByText("Auditors")).toBeNull();
  });

  it("delete asks for confirmation and removes the role from the saved payload", async () => {
    const bodies = capturePuts();
    const user = userEvent.setup();
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    await user.click(screen.getByRole("button", { name: /delete/i }));
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /cancel/i }));
    expect(screen.getByText("Key admins")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /delete/i }));
    await user.click(screen.getByRole("button", { name: /confirm delete/i }));
    expect(screen.queryByText("Key admins")).toBeNull();
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({ roles: [], version: CONSOLE_ROLES_DOC.version });
  });

  it("Reload after a 409 shows the server's current roles, never the stale draft, and saves against the new version", async () => {
    const user = userEvent.setup();
    // The server state moves on between the first GET and the PUT: another
    // admin saved a new role list (version 5) that revoked "Key admins".
    let serverDoc = structuredClone(CONSOLE_ROLES_DOC);
    const puts: { roles: { id: string; name: string }[]; version: number }[] = [];
    server.use(
      http.get(`${API_BASE}/v1/console-roles`, () => HttpResponse.json(serverDoc)),
      http.put(`${API_BASE}/v1/console-roles`, async ({ request }) => {
        const body = (await request.json()) as { roles: never[]; version: number };
        puts.push(body as never);
        if (body.version !== serverDoc.version) {
          return HttpResponse.json({ code: "conflict", message: "stale" }, { status: 409 });
        }
        serverDoc = { ...serverDoc, roles: body.roles, version: serverDoc.version + 1 };
        return HttpResponse.json(serverDoc);
      }),
    );
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    serverDoc = {
      ...serverDoc,
      version: 5,
      roles: [{ id: "ops", name: "Ops team", description: "", permissions: { rules: "read" }, members: [] }],
    };

    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "Mine");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/someone else saved a newer version/i);
    // Save is blocked until the admin reloads.
    expect(screen.getByRole("button", { name: /^save$/i })).toBeDisabled();

    await user.click(within(alert).getByRole("button", { name: /reload/i }));
    expect(await screen.findByText("Ops team")).toBeInTheDocument();
    expect(screen.queryByText("Key admins")).toBeNull();
    expect(screen.queryByText("Mine")).toBeNull();
    expect(screen.queryByText(/unsaved changes/i)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();

    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "Mine");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]!.version).toBe(5);
    expect(puts[1]!.roles.map((r) => r.id)).toEqual(["ops", "mine"]);
  });

  it("a failed save (409) refreshes the query", async () => {
    const user = userEvent.setup();
    let gets = 0;
    server.use(
      http.get(`${API_BASE}/v1/console-roles`, () => {
        gets += 1;
        return HttpResponse.json(CONSOLE_ROLES_DOC);
      }),
      http.put(`${API_BASE}/v1/console-roles`, () =>
        HttpResponse.json({ code: "conflict", message: "stale" }, { status: 409 }),
      ),
    );
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    expect(gets).toBe(1);
    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "Auditors");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await screen.findByRole("alert");
    await waitFor(() => expect(gets).toBe(2));
  });

  it("a role named New can still be edited, and keeps its id", async () => {
    const bodies = capturePuts();
    const user = userEvent.setup();
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    await user.click(screen.getByRole("button", { name: /new role/i }));
    await user.type(screen.getByLabelText(/^name/i), "New");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect((bodies[0] as { roles: { id: string }[] }).roles.map((r) => r.id)).toContain("new");

    await user.click(await screen.findByRole("button", { name: "Edit New" }));
    expect(screen.getByRole("heading", { name: "Edit role" })).toBeInTheDocument();
    expect(screen.getByLabelText(/^name/i)).toHaveValue("New");
    await user.type(screen.getByLabelText(/^description/i), "edited");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    const roles = (bodies[1] as { roles: { id: string; name: string }[] }).roles;
    expect(roles.filter((r) => r.id === "new")).toHaveLength(1);
    expect(roles.some((r) => r.id.startsWith("new-"))).toBe(false);
  });

  it("never lets an existing id change when editing", async () => {
    const bodies = capturePuts();
    const user = userEvent.setup();
    renderApp(<RolesSection />);
    await screen.findByText("Key admins");
    await user.click(screen.getByRole("button", { name: /^edit/i }));
    const name = screen.getByLabelText(/^name/i);
    await user.clear(name);
    await user.type(name, "Renamed");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    await user.click(screen.getByRole("button", { name: /^save$/i }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    const sent = bodies[0] as { roles: { id: string; name: string }[] };
    expect(sent.roles[0]).toMatchObject({ id: "role-key-admins", name: "Renamed" });
  });
});

describe("Roles section on the Settings page", () => {
  it("is shown to an admin, last", async () => {
    renderApp(<SettingsPage />, { route: "/settings" });
    expect(await screen.findByRole("heading", { name: "Roles" })).toBeInTheDocument();
  });

  it("is never rendered for a role holder, even one with every area at edit, and fires no request", async () => {
    setMockIdentity(
      meWithPermissions({ api_keys: "edit", rules: "edit", scim_tokens: "edit", account_sync: "edit" }),
    );
    let fired = false;
    server.events.on("request:start", ({ request }) => {
      if (request.url.includes("/v1/console-roles")) fired = true;
    });
    renderApp(<SettingsPage />, { route: "/settings" });
    await screen.findByRole("heading", { name: /access rules/i });
    expect(screen.queryByRole("heading", { name: "Roles" })).toBeNull();
    expect(fired).toBe(false);
    server.events.removeAllListeners();
  });

  it("is never rendered for a non-admin without access", async () => {
    setMockIdentity(ME_USER);
    const { container } = renderApp(<SettingsPage />, { route: "/settings" });
    await waitFor(() => expect(container.textContent).toBe(""));
    expect(screen.queryByRole("heading", { name: "Roles" })).toBeNull();
  });
});

describe("RolesSection view-only areas", () => {
  it("names them in the access summary", async () => {
    setMockIdentity(ME_ADMIN);
    server.use(
      http.get(`${API_BASE}/v1/console-roles`, () =>
        HttpResponse.json({
          ...CONSOLE_ROLES_DOC,
          roles: [{ ...CONSOLE_ROLES_DOC.roles[0], permissions: { audit: "read", requests: "read" } }],
        }),
      ),
    );
    renderApp(<RolesSection />);
    expect(await screen.findByText("Audit log: Read, Requests and grants: Read")).toBeInTheDocument();
  });
});

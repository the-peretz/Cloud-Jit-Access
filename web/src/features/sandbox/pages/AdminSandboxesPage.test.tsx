// web/src/features/sandbox/pages/AdminSandboxesPage.test.tsx
//
// "All sandboxes" against the backend-shaped admin mock (nine leases, four per
// page, pool 12/5/7). What a wrong page gets wrong silently: a request fired for
// a non-admin, a null that prints "Invalid Date" or "$NaN", an export that stops
// at the pages already on screen (or at an empty page that still carries a
// token), and a half file after a failed page.
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";
import { Route, Routes } from "react-router";
import { server } from "../../../mocks/server";
import { API_BASE, setMockIdentity } from "../../../mocks/handlers";
import {
  ME_ADMIN_SANDBOX,
  ME_USER,
  ME_USER_SANDBOX,
  meWithPermissions,
} from "../../../mocks/data";
import { SANDBOX_ADMIN_LEASES, SANDBOX_LEASES, resetSandbox } from "../../../mocks/sandbox";
import { renderApp } from "../../../test/render";
import { formatDate, lastNDays } from "../../../lib/time";
import { formatUsd } from "../../../lib/money";
import type { AdminSandboxPage, SandboxLease } from "../types";
import { CSV_COLUMNS } from "../lib/csv";
import { AdminSandboxesPage } from "./AdminSandboxesPage";

const LIST_URL = `${API_BASE}/v1/admin/sandbox/leases`;

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
beforeEach(() => setMockIdentity(ME_ADMIN_SANDBOX));
afterEach(() => {
  vi.restoreAllMocks();
  server.events.removeAllListeners();
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetSandbox();
});
afterAll(() => server.close());

function renderPage() {
  return renderApp(
    <Routes>
      <Route path="sandbox/admin" element={<AdminSandboxesPage />} />
    </Routes>,
    { route: "/sandbox/admin" },
  );
}

/** Counts `GET /v1/admin/sandbox/leases` calls, answering with the stock mock. */
function countListRequests(): string[] {
  const tokens: string[] = [];
  server.events.on("request:start", ({ request }) => {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/v1/admin/sandbox/leases") {
      tokens.push(url.searchParams.get("next_token") ?? "");
    }
  });
  return tokens;
}

/** Resolves once /v1/me has been answered, so "renders nothing" is not "not loaded yet". */
function meAnswered(): Promise<void> {
  return new Promise((resolve) => {
    const listener = ({ request }: { request: Request }) => {
      if (new URL(request.url).pathname === "/v1/me") {
        server.events.removeListener("response:mocked", listener);
        resolve();
      }
    };
    server.events.on("response:mocked", listener);
  });
}

function page(items: SandboxLease[], next: string | null): AdminSandboxPage {
  return { items, next_token: next, pool: { total: 3, leased: 1, idle: 2 } };
}

function bodyRows() {
  const table = screen.getByRole("table", { name: "All sandbox leases" });
  return within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
}

/** Captures the Blob an export hands to `createObjectURL`, and the anchor it clicks. */
function stubDownload() {
  const blobs: Blob[] = [];
  const clicked: Array<{ download: string; href: string }> = [];
  const create = vi.fn((blob: Blob) => {
    blobs.push(blob);
    return "blob:mock-sandbox-csv";
  });
  const revoke = vi.fn();
  Object.defineProperty(URL, "createObjectURL", { configurable: true, writable: true, value: create });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, writable: true, value: revoke });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    clicked.push({ download: this.download, href: this.href });
  });
  return { blobs, clicked, create, revoke };
}

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

describe("admin guard", () => {
  it("non-admin renders nothing and fires no request", async () => {
    setMockIdentity(ME_USER_SANDBOX);
    const tokens = countListRequests();
    const answered = meAnswered();
    const { container } = renderPage();
    await answered;
    await act(async () => {
      await delay(50);
    });
    expect(container).toBeEmptyDOMElement();
    expect(tokens).toEqual([]);
  });

  it("renders nothing while identity is still loading", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, async () => {
        await delay(100);
        return HttpResponse.json(ME_ADMIN_SANDBOX);
      }),
    );
    const { container } = renderPage();
    expect(container).toBeEmptyDOMElement();
    expect(await screen.findByRole("table", { name: "All sandbox leases" })).toBeInTheDocument();
  });

  it("an identity failure is an error, not a privilege verdict", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json({ code: "internal_error", message: "Identity is down" }, { status: 500 }),
      ),
    );
    renderPage();
    expect(await screen.findByText("Identity is down")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});

describe("list", () => {
  it("admin sees tiles, rows and load more", async () => {
    renderPage();
    expect(await screen.findByRole("heading", { level: 1, name: "All sandboxes" })).toBeInTheDocument();
    await screen.findByRole("table", { name: "All sandbox leases" });
    expect(bodyRows()).toHaveLength(4);

    for (const [label, value] of [
      ["Total", "12"],
      ["Leased", "5"],
      ["Idle", "7"],
    ]) {
      const tile = screen.getByText(label).closest("div") as HTMLElement;
      expect(within(tile).getByText(value)).toBeInTheDocument();
    }

    const headers = screen.getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(["Holder", "Team", "Account", "Status", "Spend", "Ends", "Jira"]);

    await userEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(bodyRows()).toHaveLength(8));
    await userEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(bodyRows()).toHaveLength(SANDBOX_ADMIN_LEASES.length));
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
  });

  it("shows the account name with a mono id, status chip, spend and end date", async () => {
    server.use(
      http.get(LIST_URL, () => HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], null))),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    const row = within(bodyRows()[0]);
    expect(row.getByText(SANDBOX_LEASES.active.holder_email)).toBeInTheDocument();
    expect(row.getByText("Team-RnD")).toBeInTheDocument();
    expect(row.getByText("sandbox-pool-007")).toBeInTheDocument();
    expect(row.getByText("111122223333")).toHaveClass("font-mono");
    expect(row.getByRole("status")).toHaveTextContent("Active");
    expect(row.getByText(formatUsd(36.4))).toBeInTheDocument();
    expect(row.getByText(formatDate(SANDBOX_LEASES.active.expires_at))).toBeInTheDocument();
    expect(row.getByText("RND-1234")).toBeInTheDocument();
    expect(row.queryByRole("link")).not.toBeInTheDocument();
  });

  it("renders a dash, never Invalid Date or $NaN, for every null", async () => {
    server.use(
      http.get(LIST_URL, () =>
        HttpResponse.json(page([{ ...SANDBOX_LEASES.requested, team: null, grants: null }], null)),
      ),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    const row = bodyRows()[0];
    const cells = within(row).getAllByRole("cell");
    // Team, Account, Spend, Ends, Jira
    for (const i of [1, 2, 4, 5, 6]) expect(cells[i]).toHaveTextContent("—");
    expect(row.textContent).not.toMatch(/Invalid Date|NaN|null|undefined/);
  });

  it("links Jira only when the value already is an https URL", async () => {
    server.use(
      http.get(LIST_URL, () =>
        HttpResponse.json(
          page(
            [
              { ...SANDBOX_LEASES.active, lease_id: "a", jira_ref: "https://api.test/browse/RND-9" },
              { ...SANDBOX_LEASES.active, lease_id: "b", jira_ref: "RND-10" },
              { ...SANDBOX_LEASES.active, lease_id: "c", jira_ref: "javascript:alert(1)" },
              { ...SANDBOX_LEASES.active, lease_id: "d", jira_ref: "http://api.test/browse/RND-11" },
            ],
            null,
          ),
        ),
      ),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    const links = screen.getAllByRole("link");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "https://api.test/browse/RND-9");
    expect(links[0]).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(screen.getByText("RND-10")).toBeInTheDocument();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
  });

  it("an empty list says No sandboxes yet and still shows the pool", async () => {
    server.use(http.get(LIST_URL, () => HttpResponse.json(page([], null))));
    renderPage();
    expect(await screen.findByText("No sandboxes yet")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getByText("Leased")).toBeInTheDocument();
  });

  it("copes with a pool of nulls", async () => {
    server.use(
      http.get(LIST_URL, () =>
        HttpResponse.json({ items: [], next_token: null, pool: { total: null, leased: null, idle: null } }),
      ),
    );
    renderPage();
    await screen.findByText("No sandboxes yet");
    expect(screen.getByText("Total").closest("div")).toHaveTextContent("—");
  });

  it("an empty page that carries a token still offers Load more", async () => {
    server.use(
      http.get(LIST_URL, ({ request }) => {
        const token = new URL(request.url).searchParams.get("next_token");
        return HttpResponse.json(
          token === null ? page([], "t2") : page([{ ...SANDBOX_LEASES.active, grants: null }], null),
        );
      }),
    );
    renderPage();
    const more = await screen.findByRole("button", { name: "Load more" });
    await userEvent.click(more);
    await waitFor(() => expect(bodyRows()).toHaveLength(1));
  });

  it("a first-page failure is an error with Try again", async () => {
    let fail = true;
    server.use(
      http.get(LIST_URL, () =>
        fail
          ? HttpResponse.json({ code: "internal_error", message: "List is down" }, { status: 500 })
          : HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], null)),
      ),
    );
    renderPage();
    expect(await screen.findByText("List is down")).toBeInTheDocument();
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table", { name: "All sandbox leases" })).toBeInTheDocument();
  });

  it("has exactly one primary action, and Export CSV is not it", async () => {
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    const exportButton = screen.getByRole("button", { name: "Export CSV" });
    // The default variant is the filled `bg-primary` pill; the outline variant is not.
    expect(exportButton.className).not.toContain("bg-primary");
    for (const button of screen.getAllByRole("button")) {
      expect(button.className).not.toContain("bg-primary");
    }
  });
});

describe("export", () => {
  it("export loads every page then downloads a csv", async () => {
    const dl = stubDownload();
    const tokens = countListRequests();
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    expect(tokens).toEqual([""]);

    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(dl.create).toHaveBeenCalledTimes(1));

    // Every remaining page, once each, in order.
    expect(tokens).toEqual(["", "4", "8"]);
    expect(dl.blobs[0].type).toMatch(/^text\/csv/);
    const text = await readBlob(dl.blobs[0]);
    const lines = text.trimEnd().split("\r\n");
    expect(lines[0]).toBe(CSV_COLUMNS.join(","));
    expect(lines).toHaveLength(SANDBOX_ADMIN_LEASES.length + 1);
    expect(lines.slice(1).map((l) => l.split(",")[0])).toEqual(
      SANDBOX_ADMIN_LEASES.map((l) => l.lease_id),
    );

    expect(dl.clicked).toHaveLength(1);
    expect(dl.clicked[0].download).toBe(`sandbox-leases-${lastNDays(1).to_date}.csv`);
    expect(dl.clicked[0].download).toMatch(/^sandbox-leases-\d{4}-\d{2}-\d{2}\.csv$/);
    expect(dl.clicked[0].href).toBe("blob:mock-sandbox-csv");
    expect(dl.revoke).toHaveBeenCalledWith("blob:mock-sandbox-csv");
    // The temporary anchor does not stay in the document.
    expect(document.querySelector("a[download]")).toBeNull();
    // The rows it fetched are on screen too.
    await waitFor(() => expect(bodyRows()).toHaveLength(SANDBOX_ADMIN_LEASES.length));
  });

  it("exports only the one page when there is nothing more, without another request", async () => {
    const dl = stubDownload();
    server.use(
      http.get(LIST_URL, () => HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], null))),
    );
    const tokens = countListRequests();
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(dl.create).toHaveBeenCalled());
    expect(tokens).toEqual([""]);
    expect((await readBlob(dl.blobs[0])).trimEnd().split("\r\n")).toHaveLength(2);
  });

  it("walks through an empty page that still carries a token", async () => {
    const dl = stubDownload();
    server.use(
      http.get(LIST_URL, ({ request }) => {
        const token = new URL(request.url).searchParams.get("next_token");
        if (token === null) return HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], "t2"));
        if (token === "t2") return HttpResponse.json(page([], "t3"));
        return HttpResponse.json(page([{ ...SANDBOX_LEASES.ended, grants: null }], null));
      }),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(dl.create).toHaveBeenCalled());
    const ids = (await readBlob(dl.blobs[0]))
      .trimEnd()
      .split("\r\n")
      .slice(1)
      .map((l) => l.split(",")[0]);
    expect(ids).toEqual(["lease-active", "lease-ended"]);
  });

  it("disables the button while exporting and re-enables it after", async () => {
    const dl = stubDownload();
    server.use(
      http.get(LIST_URL, async ({ request }) => {
        const token = new URL(request.url).searchParams.get("next_token");
        if (token !== null) await delay(80);
        return HttpResponse.json(
          token === null ? page([{ ...SANDBOX_LEASES.active, grants: null }], "t2") : page([], null),
        );
      }),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    const busy = await screen.findByRole("button", { name: "Exporting…" });
    expect(busy).toBeDisabled();
    await waitFor(() => expect(dl.create).toHaveBeenCalled());
    expect(await screen.findByRole("button", { name: "Export CSV" })).toBeEnabled();
  });

  it("a failed page is reported and no file is produced", async () => {
    const dl = stubDownload();
    server.use(
      http.get(LIST_URL, ({ request }) => {
        const token = new URL(request.url).searchParams.get("next_token");
        if (token === "4") {
          return HttpResponse.json({ code: "internal_error", message: "Page two failed" }, { status: 500 });
        }
        return HttpResponse.json(
          page(
            SANDBOX_ADMIN_LEASES.slice(0, 4).map((l) => ({ ...l, grants: null })),
            "4",
          ),
        );
      }),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    expect(await screen.findByText("Page two failed")).toBeInTheDocument();
    expect(dl.create).not.toHaveBeenCalled();
    expect(dl.clicked).toHaveLength(0);
    // The rows already loaded stay, and the button is usable again.
    expect(bodyRows()).toHaveLength(4);
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled();
  });

  it("a retry after a failed page produces the file", async () => {
    const dl = stubDownload();
    let fail = true;
    server.use(
      http.get(LIST_URL, ({ request }) => {
        const token = new URL(request.url).searchParams.get("next_token");
        if (token === "t2") {
          return fail
            ? HttpResponse.json({ code: "internal_error", message: "Page two failed" }, { status: 500 })
            : HttpResponse.json(page([{ ...SANDBOX_LEASES.ended, grants: null }], null));
        }
        return HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], "t2"));
      }),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await screen.findByText("Page two failed");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(dl.create).toHaveBeenCalledTimes(1));
    expect((await readBlob(dl.blobs[0])).trimEnd().split("\r\n")).toHaveLength(3);
    expect(screen.queryByText("Page two failed")).not.toBeInTheDocument();
  });

  it("stops with an error when the server keeps returning the same token", async () => {
    const dl = stubDownload();
    server.use(
      http.get(LIST_URL, () => HttpResponse.json(page([{ ...SANDBOX_LEASES.active, grants: null }], "stuck"))),
    );
    renderPage();
    await screen.findByRole("table", { name: "All sandbox leases" });
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(dl.create).not.toHaveBeenCalled();
  });
});

describe("AdminSandboxesPage as a view-only role holder", () => {
  it("loads the leases with the sandboxes area", async () => {
    setMockIdentity({ ...meWithPermissions({ sandboxes: "read" }), sandbox: ME_USER_SANDBOX.sandbox! });
    renderPage();
    expect(await screen.findByRole("table", { name: /all sandbox leases/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /export csv/i })).toBeInTheDocument();
  });

  it("renders nothing and asks for nothing with only other areas", async () => {
    setMockIdentity({
      ...meWithPermissions({ audit: "read", requests: "read" }),
      sandbox: ME_USER_SANDBOX.sandbox!,
    });
    const tokens = countListRequests();
    const answered = meAnswered();
    renderPage();
    await answered;
    await act(async () => {});
    expect(screen.queryByRole("heading", { name: /all sandboxes/i })).not.toBeInTheDocument();
    expect(tokens).toEqual([]);
  });
});

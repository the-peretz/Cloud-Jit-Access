// web/src/features/sandbox/pages/MySandboxPage.test.tsx
//
// My sandbox against the backend-shaped mocks: one case per row of the state
// table, then the ones a wrong page gets wrong silently: `grants: null` is not
// "nobody", a frozen lease offers nothing, a pending extension keeps the OLD end
// date, a double click on Extend is one request, and a paused lane hides the
// request link but never the holder's own sandbox.
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";
import { Route, Routes } from "react-router";
import { server } from "../../../mocks/server";
import { API_BASE, setMockIdentity } from "../../../mocks/handlers";
import { ME_USER, ME_USER_SANDBOX, ME_USER_SANDBOX_PAUSED } from "../../../mocks/data";
import {
  SANDBOX_LEASES,
  SANDBOX_LEASE_DELAYED,
  SANDBOX_LEASE_EXTENSION_PENDING,
  SANDBOX_TERMS,
  resetSandbox,
  setMockSandbox,
} from "../../../mocks/sandbox";
import { renderApp } from "../../../test/render";
import { formatDate, formatDateTime } from "../../../lib/time";
import { formatUsd } from "../../../lib/money";
import type { MySandbox, SandboxEndReason, SandboxLease } from "../types";
import { MySandboxPage } from "./MySandboxPage";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
beforeEach(() => setMockIdentity(ME_USER_SANDBOX));
afterEach(() => {
  vi.useRealTimers();
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetSandbox();
});
afterAll(() => server.close());

function renderPage() {
  return renderApp(
    <Routes>
      <Route path="sandbox" element={<MySandboxPage />} />
      <Route path="sandbox/request" element={<h1>Request page</h1>} />
    </Routes>,
    { route: "/sandbox" },
  );
}

const ACTIVE = SANDBOX_LEASES.active;
const ACTIVE_NAME = ACTIVE.account_name ?? "";

/** `started_at` + `extend_total_days`, which is what the extend dialog promises. */
function extendedEnd(lease: SandboxLease, days: number): string {
  const started = new Date(lease.started_at ?? "").getTime();
  return formatDate(new Date(started + days * 86_400_000).toISOString());
}

/** The `dt` of one detail row; its value is the next sibling. */
const term = (label: string) => screen.getByText(label, { selector: "dt" });

async function openActive(overrides: Partial<SandboxLease> = {}) {
  setMockSandbox({ lease: { ...ACTIVE, ...overrides } });
  renderPage();
  return screen.findByRole("heading", { level: 2, name: ACTIVE_NAME });
}

describe("no lease", () => {
  it("shows the empty state with a Request a sandbox link", async () => {
    renderPage();
    expect(await screen.findByText("You don't have a sandbox")).toBeInTheDocument();
    const link = screen.getByRole("link", { name: "Request a sandbox" });
    expect(link).toHaveAttribute("href", "/sandbox/request");
  });

  it("paused: the empty state stays, the request link is replaced by the pause notice", async () => {
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    setMockSandbox({ accepting: false });
    renderPage();
    expect(await screen.findByText("You don't have a sandbox")).toBeInTheDocument();
    expect(screen.getByText(/New sandboxes are paused right now/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Request a sandbox" })).not.toBeInTheDocument();
  });
});

describe("a sandbox being prepared", () => {
  it.each([
    ["requested", "Requested"],
    ["provisioning", "Getting ready"],
    ["activating", "Getting ready"],
  ] as const)("%s shows the chip, the wait text and no buttons", async (status, label) => {
    setMockSandbox({ lease: SANDBOX_LEASES[status] });
    renderPage();
    expect(
      await screen.findByText("Getting your sandbox ready… this usually takes a few minutes."),
    ).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(label);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /request/i })).not.toBeInTheDocument();
  });

  it("provisioning_delayed swaps in the reassurance and says do not request again", async () => {
    setMockSandbox({ lease: SANDBOX_LEASE_DELAYED });
    renderPage();
    expect(
      await screen.findByText(
        "This is taking longer than usual. The IT team has been notified and will sort it out; you don't need to request again.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/this usually takes a few minutes/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("provisioning polls and stops when active", async () => {
    // Only the interval is faked: the request/response plumbing stays real, so the
    // page is driven through the DOM exactly as a person would see it change.
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    let reads = 0;
    let current: SandboxLease = SANDBOX_LEASES.provisioning;
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () => {
        reads += 1;
        const body: MySandbox = {
          lease: current,
          teams: ["Team-RnD"],
          terms: SANDBOX_TERMS,
          accepting: true,
          default_role: null,
        };
        return HttpResponse.json(body);
      }),
    );
    renderPage();
    expect(await screen.findByRole("status")).toHaveTextContent("Getting ready");
    expect(reads).toBe(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    await waitFor(() => expect(reads).toBe(2));
    expect(screen.getByRole("status")).toHaveTextContent("Getting ready");

    current = ACTIVE;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Active"));
    expect(reads).toBe(3);

    // Settled: no further traffic, however long the page stays open.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(reads).toBe(3);
  });
});

describe("an active sandbox", () => {
  it("shows the account, chip, dates, team and who has access", async () => {
    await openActive();
    expect(screen.getByRole("status")).toHaveTextContent("Active");
    const details = term("Account").closest("dl") as HTMLElement;
    const scope = within(details);
    expect(scope.getByText(ACTIVE.account_id ?? "")).toHaveClass("font-mono");
    expect(scope.getByText(formatDateTime(ACTIVE.started_at))).toBeInTheDocument();
    expect(scope.getByText(new RegExp(`^${formatDate(ACTIVE.expires_at)} · `))).toBeInTheDocument();
    expect(scope.getByText("Team-RnD")).toBeInTheDocument();
    expect(scope.getByText("RND-1234")).toBeInTheDocument();
    expect(scope.getByText(ACTIVE.holder_email)).toBeInTheDocument();
    expect(scope.getByText(`until ${formatDateTime(ACTIVE.expires_at)}`)).toBeInTheDocument();
    expect(
      screen.getByText("Three days before the end, you'll get a Slack message with the Extend link."),
    ).toBeInTheDocument();
  });

  it("active shows Request access opening the dialog with the account preselected", async () => {
    // The mock role catalog has no DevAdminAccess; the real one offers it for a pool account.
    server.use(
      http.get(`${API_BASE}/v1/roles`, () =>
        HttpResponse.json({
          items: [
            { name: "ReadOnlyAccess", provider: "aws", time_limited: false, duration_hours: null },
            { name: "DevAdminAccess", provider: "aws", time_limited: true, duration_hours: 8 },
          ],
          next_token: null,
        }),
      ),
    );
    const user = userEvent.setup();
    await openActive();
    await user.click(screen.getByRole("button", { name: "Request access" }));
    const dialog = await screen.findByRole("dialog", { name: "New request" });
    expect(within(dialog).getByLabelText("Provider")).toHaveValue("aws");
    await waitFor(() =>
      expect(within(dialog).getByLabelText("Account")).toHaveValue(ACTIVE.account_id),
    );
    await waitFor(() => expect(within(dialog).getByLabelText("Role")).toHaveValue("DevAdminAccess"));
  });

  it("preselects the role the server names, whatever it is called", async () => {
    server.use(
      http.get(`${API_BASE}/v1/roles`, () =>
        HttpResponse.json({
          items: [
            { name: "ViewOnlyAccess", provider: "aws", time_limited: false, duration_hours: null },
            { name: "PowerUserAccess", provider: "aws", time_limited: true, duration_hours: 8 },
          ],
          next_token: null,
        }),
      ),
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({
          lease: ACTIVE,
          teams: [],
          terms: SANDBOX_TERMS,
          accepting: true,
          default_role: "PowerUserAccess",
        }),
      ),
    );
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Request access" }));
    const dialog = await screen.findByRole("dialog", { name: "New request" });
    await waitFor(() => expect(within(dialog).getByLabelText("Role")).toHaveValue("PowerUserAccess"));
  });

  it("has exactly one primary button: Request access", async () => {
    await openActive();
    const extend = screen.getByRole("button", { name: `Extend to ${SANDBOX_TERMS.extend_total_days} days` });
    expect(extend.className).toMatch(/border-border-strong/);
    expect(screen.getByRole("button", { name: "Request access" }).className).toMatch(/bg-primary/);
    expect(
      screen.getAllByRole("button").filter((button) => /\bbg-primary\b/.test(button.className)),
    ).toHaveLength(1);
  });
});

describe("who has access", () => {
  it("an empty array reads as Nobody yet", async () => {
    await openActive({ grants: [] });
    expect(screen.getByText("Nobody yet")).toBeInTheDocument();
    expect(screen.queryByText(/Couldn't load who has access/)).not.toBeInTheDocument();
  });

  it("null means the grants could not be read, which is NOT nobody", async () => {
    await openActive({ grants: null });
    expect(screen.getByText("Couldn't load who has access")).toBeInTheDocument();
    expect(screen.queryByText("Nobody yet")).not.toBeInTheDocument();
  });

  it("a grant without an end date shows no 'until' and a role", async () => {
    await openActive({
      grants: [
        { email: "teammate@example.org", role: "DevAdminAccess", expires_at: null },
        { email: ACTIVE.holder_email, role: "SandboxAdmin", expires_at: ACTIVE.expires_at },
      ],
    });
    const row = screen.getByText("teammate@example.org").closest("li") as HTMLElement;
    expect(within(row).getByText(/DevAdminAccess/)).toBeInTheDocument();
    expect(within(row).queryByText(/until/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/until/)).toHaveLength(1);
  });
});

describe("Jira", () => {
  it("a bare key is plain text, never a link", async () => {
    await openActive({ jira_ref: "RND-1234" });
    expect(screen.getByText("RND-1234")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "RND-1234" })).not.toBeInTheDocument();
  });

  it("an https:// reference is a link", async () => {
    const url = "https://api.test/browse/RND-1234";
    await openActive({ jira_ref: url });
    expect(screen.getByRole("link", { name: url })).toHaveAttribute("href", url);
  });

  it("anything else that looks like a URL stays plain text", async () => {
    await openActive({ jira_ref: "javascript:alert(1)" });
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).not.toBeInTheDocument();
  });

  it("no ticket renders an em dash", async () => {
    await openActive({ jira_ref: null });
    const row = term("Jira").nextElementSibling as HTMLElement;
    expect(row).toHaveTextContent("—");
  });
});

describe("null-safe dates", () => {
  it("an active lease with no started_at or expires_at still renders", async () => {
    await openActive({ started_at: null, expires_at: null, can_extend: false });
    expect(screen.getByRole("status")).toHaveTextContent("Active");
    expect(screen.queryByText(/Invalid Date/)).not.toBeInTheDocument();
    expect(term("Ends").nextElementSibling).toHaveTextContent("—");
  });
});

describe("extend", () => {
  const TOTAL = SANDBOX_TERMS.extend_total_days;
  const extendButton = () => screen.getByRole("button", { name: `Extend to ${TOTAL} days` });

  it("shows Extend only when can_extend", async () => {
    // Paused: the backend answers can_extend false, and the page follows it.
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    setMockSandbox({ accepting: false });
    await openActive();
    expect(screen.queryByRole("button", { name: /Extend/ })).not.toBeInTheDocument();
  });

  it("the dialog states the total, the end date from started_at, and the one-time rule", async () => {
    const user = userEvent.setup();
    await openActive();
    await user.click(extendButton());
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(
        `Extend to ${TOTAL} days in total? The sandbox will end on ${extendedEnd(ACTIVE, TOTAL)}. You can only extend once.`,
      ),
    ).toBeInTheDocument();
  });

  it("takes the number of days from terms, never a constant", async () => {
    const terms = { ...SANDBOX_TERMS, extend_total_days: 45 };
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({ lease: ACTIVE, teams: ["Team-RnD"], terms, accepting: true }),
      ),
    );
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Extend to 45 days" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Extend to 45 days in total\?/)).toBeInTheDocument();
    expect(within(dialog).getByText(new RegExp(`end on ${extendedEnd(ACTIVE, 45)}\\.`))).toBeInTheDocument();
  });

  it("extend only when can_extend, and the dialog sends one keyed request", async () => {
    const posts: (string | null)[] = [];
    server.use(
      http.post(`${API_BASE}/v1/sandbox/leases/:id/extend`, async ({ request }) => {
        posts.push(request.headers.get("Idempotency-Key"));
        await delay(80);
        return HttpResponse.json(
          { ...ACTIVE, extension: { status: "pending", target_expires_at: null }, can_extend: false, grants: null },
          { status: 202 },
        );
      }),
    );
    const user = userEvent.setup();
    await openActive();
    await user.click(extendButton());
    const dialog = await screen.findByRole("dialog");
    const confirm = within(dialog).getByRole("button", { name: `Extend to ${TOTAL} days` });
    await user.dblClick(confirm);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toBeTruthy();
    expect(confirm).toBeDisabled();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(posts).toHaveLength(1);
  });

  it("a retry inside one open reuses the key, and a reopened dialog mints a new one", async () => {
    const keys: (string | null)[] = [];
    server.use(
      http.post(`${API_BASE}/v1/sandbox/leases/:id/extend`, ({ request }) => {
        keys.push(request.headers.get("Idempotency-Key"));
        return HttpResponse.json(
          { code: "transient", message: "Try again.", request_id: "req-x" },
          { status: 503, headers: { "x-request-id": "req-x" } },
        );
      }),
    );
    const user = userEvent.setup();
    await openActive();

    await user.click(extendButton());
    let dialog = await screen.findByRole("dialog");
    const confirm = () => within(dialog).getByRole("button", { name: `Extend to ${TOTAL} days` });
    await user.click(confirm());
    await within(dialog).findByRole("alert");
    expect(within(dialog).getByText(/Try again\./)).toBeInTheDocument();
    await user.click(confirm());
    await waitFor(() => expect(keys).toHaveLength(2));
    expect(keys[1]).toBe(keys[0]);

    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await user.click(extendButton());
    dialog = await screen.findByRole("dialog");
    await user.click(confirm());
    await waitFor(() => expect(keys).toHaveLength(3));
    expect(keys[2]).toBeTruthy();
    expect(keys[2]).not.toBe(keys[0]);
  });

  it("after a successful extend the page shows the pending text in place of the button", async () => {
    const user = userEvent.setup();
    await openActive();
    await user.click(extendButton());
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: `Extend to ${TOTAL} days` }));
    expect(await screen.findByText("Extension requested — confirming with AWS…")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Extend to/ })).not.toBeInTheDocument();
  });

  it("Escape closes the dialog and returns focus to the Extend button", async () => {
    const user = userEvent.setup();
    await openActive();
    await user.click(extendButton());
    await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(extendButton()).toHaveFocus();
  });
});

describe("an extension in flight", () => {
  it("pending extension shows the confirming text and keeps the old end date", async () => {
    setMockSandbox({ lease: SANDBOX_LEASE_EXTENSION_PENDING });
    renderPage();
    expect(await screen.findByText("Extension requested — confirming with AWS…")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Extend to/ })).not.toBeInTheDocument();
    const ends = term("Ends").nextElementSibling as HTMLElement;
    expect(ends).toHaveTextContent(formatDate(SANDBOX_LEASE_EXTENSION_PENDING.expires_at));
    expect(ends).not.toHaveTextContent(formatDate(SANDBOX_LEASE_EXTENSION_PENDING.extension?.target_expires_at));
  });

  it("a failed extension says the sandbox still ends on the old date", async () => {
    await openActive({
      extension: { status: "failed", target_expires_at: null },
      can_extend: false,
    });
    expect(
      screen.getByText(`Extending didn't work. Your sandbox still ends ${formatDate(ACTIVE.expires_at)}.`),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Extend to/ })).not.toBeInTheDocument();
  });

  it.each([
    { status: "confirmed", target_expires_at: "2026-11-19T09:03:00+00:00" },
    { status: "cancelled", target_expires_at: null },
    { status: null, target_expires_at: null },
  ] as const)("a $status extension adds no extra notice", async (extension) => {
    await openActive({ extension, can_extend: false });
    expect(screen.queryByText(/Extension requested/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Extending didn't work/)).not.toBeInTheDocument();
  });
});

describe("a paused lane", () => {
  it("paused hides the form but not my sandbox", async () => {
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    setMockSandbox({ accepting: false });
    await openActive();
    // The holder still sees the lease and may still ask for access to it: that is an
    // ordinary request, not a new sandbox. Extend follows the backend (false while paused).
    expect(screen.getByRole("status")).toHaveTextContent("Active");
    expect(screen.getByRole("button", { name: "Request access" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Extend to/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Request a/ })).not.toBeInTheDocument();
  });

  it("an ended lease offers no new-sandbox link while paused", async () => {
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    setMockSandbox({ accepting: false, lease: SANDBOX_LEASES.ended });
    renderPage();
    expect(await screen.findByRole("status")).toHaveTextContent("Ended");
    expect(screen.queryByRole("link", { name: "Request a new sandbox" })).not.toBeInTheDocument();
    expect(screen.getByText(/New sandboxes are paused right now/)).toBeInTheDocument();
  });
});

describe("a frozen sandbox", () => {
  it("frozen shows no access or extend buttons", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.frozen });
    renderPage();
    expect(await screen.findByRole("status")).toHaveTextContent("Frozen");
    expect(
      screen.getByText(
        `This sandbox froze at ${formatUsd(SANDBOX_TERMS.freeze_usd)}. Everyone's access was removed. Its resources stay until ${formatDate(SANDBOX_LEASES.frozen.expires_at)} or until an admin ends it.`,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Request/ })).not.toBeInTheDocument();
    expect(screen.getByRole("meter")).toBeInTheDocument();
  });

  it("a frozen lease with no end date still explains itself", async () => {
    setMockSandbox({ lease: { ...SANDBOX_LEASES.frozen, expires_at: null } });
    renderPage();
    expect(await screen.findByText(/Its resources stay until an admin ends it\./)).toBeInTheDocument();
    expect(screen.queryByText(/Invalid Date/)).not.toBeInTheDocument();
  });
});

describe("an ended or failed sandbox", () => {
  const SENTENCES: [SandboxEndReason, "ended" | "failed", string][] = [
    ["expired", "ended", "It reached its end date and was wiped."],
    ["budget_exceeded", "ended", "It was ended and wiped."],
    ["terminated", "ended", "It was ended and wiped."],
    ["admin", "ended", "It was ended and wiped."],
    ["pool_empty", "failed", "No sandbox was available. Try again later."],
    ["provisioning_failed", "failed", "We couldn't set it up. Try again, or tell the IT team."],
  ];

  it.each(SENTENCES)("%s on a %s lease reads %j", async (reason, status, sentence) => {
    setMockSandbox({ lease: { ...SANDBOX_LEASES[status], end_reason: reason } });
    renderPage();
    expect(await screen.findByText(sentence)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(status === "ended" ? "Ended" : "Failed");
    expect(screen.getByRole("link", { name: "Request a new sandbox" })).toHaveAttribute(
      "href",
      "/sandbox/request",
    );
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("a terminal lease with no end_reason still renders with a plain fallback", async () => {
    setMockSandbox({ lease: { ...SANDBOX_LEASES.ended, end_reason: null } });
    renderPage();
    expect(await screen.findByText("It has ended.")).toBeInTheDocument();
  });
});

describe("spend", () => {
  it("spend meter exposes aria values", async () => {
    await openActive();
    const meter = screen.getByRole("meter");
    expect(meter).toHaveAttribute("aria-valuemin", "0");
    expect(meter).toHaveAttribute("aria-valuemax", String(SANDBOX_TERMS.freeze_usd));
    expect(meter).toHaveAttribute("aria-valuenow", String(ACTIVE.last_spend_usd));
    expect(screen.getByText(formatUsd(ACTIVE.last_spend_usd))).toBeInTheDocument();
    expect(screen.getByText(`of ${formatUsd(SANDBOX_TERMS.freeze_usd)}`)).toBeInTheDocument();
    expect(screen.getByText(`Notice at ${formatUsd(SANDBOX_TERMS.notice_usd)}`)).toBeInTheDocument();
    expect(screen.getByText(`Freezes at ${formatUsd(SANDBOX_TERMS.freeze_usd)}`)).toBeInTheDocument();
  });

  it("states how old the reading is and that AWS reports late", async () => {
    await openActive({ last_spend_at: new Date(Date.now() - 3 * 3_600_000).toISOString() });
    expect(screen.getByText(/^Updated 3 hours ago\. AWS reports spend with a delay\.$/)).toBeInTheDocument();
  });

  it("no reading yet says so and reports zero on the meter", async () => {
    await openActive({ last_spend_usd: null, last_spend_at: null });
    expect(screen.getByText("No spend reported yet.")).toBeInTheDocument();
    expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "0");
  });

  it("clamps the bar when spend overshoots the freeze amount", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.frozen });
    renderPage();
    const meter = await screen.findByRole("meter");
    expect(meter).toHaveAttribute("aria-valuenow", String(SANDBOX_TERMS.freeze_usd));
    const fill = meter.querySelector("[data-fill]") as HTMLElement;
    expect(fill.style.width).toBe("100%");
  });

  it("is safe when freeze_usd is 0", async () => {
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({
          lease: ACTIVE,
          teams: ["Team-RnD"],
          terms: { ...SANDBOX_TERMS, freeze_usd: 0, notice_usd: 0 },
          accepting: true,
        }),
      ),
    );
    renderPage();
    const meter = await screen.findByRole("meter");
    const fill = meter.querySelector("[data-fill]") as HTMLElement;
    expect(fill.style.width).toBe("0%");
    expect(fill.style.width).not.toMatch(/NaN|Infinity/);
  });
});

describe("loading and failure", () => {
  it("shows the error with a retry when the first read fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json(
          { code: "internal", message: "Boom", request_id: "req-1" },
          { status: 500, headers: { "x-request-id": "req-1" } },
        ),
      ),
    );
    renderPage();
    expect(await screen.findByText("Boom")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("renders nothing of its own body while the lease loads", () => {
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, async () => {
        await delay("infinite");
        return HttpResponse.json({});
      }),
    );
    renderPage();
    expect(screen.queryByText("You don't have a sandbox")).not.toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});

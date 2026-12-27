// web/src/features/sandbox/pages/RequestSandboxPage.test.tsx
//
// The Request a sandbox form against the backend-shaped mocks. The cases that
// matter most are the ones a wrong form gets wrong silently: a double click
// (one request, one key), a person with a lease already (never the form), and
// a team directory that could not be read (not the same thing as "no team").
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";
import { Route, Routes } from "react-router";
import { server } from "../../../mocks/server";
import { API_BASE, setMockIdentity } from "../../../mocks/handlers";
import { ME_USER, ME_USER_SANDBOX, ME_USER_SANDBOX_PAUSED } from "../../../mocks/data";
import {
  SANDBOX_LEASES,
  SANDBOX_TERMS,
  resetSandbox,
  setMockSandbox,
} from "../../../mocks/sandbox";
import { renderApp } from "../../../test/render";
import { formatUsd } from "../../../lib/money";
import type { SandboxLeaseStatus } from "../types";
import { RequestSandboxPage } from "./RequestSandboxPage";

// Typed out on purpose, not imported: a drift from src/core/sandbox/leases.py
// NO_TEAM_MESSAGE should fail here.
const NO_TEAM_TEXT =
  "You're not in a team group in the directory, so a sandbox can't be tagged to a team. " +
  "Ask IT to add you to your Team-… group.";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
beforeEach(() => setMockIdentity(ME_USER_SANDBOX));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetSandbox();
});
afterAll(() => server.close());

function renderPage() {
  return renderApp(
    <Routes>
      <Route path="sandbox/request" element={<RequestSandboxPage />} />
      <Route path="sandbox" element={<h1>Sandbox home</h1>} />
    </Routes>,
    { route: "/sandbox/request" },
  );
}

interface Post {
  key: string | null;
  body: Record<string, unknown>;
}

/** Records every create call and answers like the backend: 202 with the new lease. */
function recordPosts(options: { delayMs?: number } = {}) {
  const posts: Post[] = [];
  server.use(
    http.post(`${API_BASE}/v1/sandbox/leases`, async ({ request }) => {
      posts.push({
        key: request.headers.get("Idempotency-Key"),
        body: (await request.json()) as Record<string, unknown>,
      });
      if (options.delayMs) await delay(options.delayMs);
      return HttpResponse.json(SANDBOX_LEASES.requested, { status: 202 });
    }),
  );
  return posts;
}

function refuse(status: number, code: string, message: string) {
  const posts: Post[] = [];
  server.use(
    http.post(`${API_BASE}/v1/sandbox/leases`, async ({ request }) => {
      posts.push({
        key: request.headers.get("Idempotency-Key"),
        body: (await request.json()) as Record<string, unknown>,
      });
      return HttpResponse.json(
        { code, message, request_id: "req-refused" },
        { status, headers: { "x-request-id": "req-refused" } },
      );
    }),
  );
  return posts;
}

async function ready() {
  return screen.findByLabelText("What will you use it for?");
}

async function fillJustification(user: ReturnType<typeof userEvent.setup>, text = "Reproduce a scan bug") {
  await user.type(await ready(), text);
}

const submitButton = () => screen.getByRole("button", { name: "Request sandbox" });

describe("RequestSandboxPage", () => {
  it("renders terms from the API, not constants", async () => {
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({
          lease: null,
          teams: ["Team-RnD"],
          accepting: true,
          terms: { lease_days: 10, extend_total_days: 45, notice_usd: 111, freeze_usd: 222 },
        }),
      ),
    );
    renderPage();
    expect(await screen.findByText("10 days")).toBeInTheDocument();
    expect(screen.getByText(/up to 45 days in total/)).toBeInTheDocument();
    expect(screen.getByText(formatUsd(111))).toBeInTheDocument();
    expect(screen.getByText(formatUsd(222))).toBeInTheDocument();
    expect(screen.queryByText(`${SANDBOX_TERMS.lease_days} days`)).not.toBeInTheDocument();
    expect(screen.queryByText(formatUsd(SANDBOX_TERMS.notice_usd))).not.toBeInTheDocument();
  });

  it("renders the header and the five terms rows", async () => {
    renderPage();
    expect(await screen.findByRole("heading", { level: 1, name: "Request a sandbox" })).toBeInTheDocument();
    expect(screen.getByText("Sandbox", { selector: "div" })).toBeInTheDocument();
    for (const lead of ["Daily", "End"]) expect(await screen.findByText(lead)).toBeInTheDocument();
    expect(screen.getByText(/Everything in it is deleted/)).toBeInTheDocument();
  });

  it("single team is read-only", async () => {
    renderPage();
    await ready();
    expect(screen.getByText("Team-RnD")).toBeInTheDocument();
    expect(screen.getByText("from your directory profile")).toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("several teams require a choice, and the chosen team travels in the body", async () => {
    setMockSandbox({ teams: ["Team-RnD", "Team-Sec"] });
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    const picker = await screen.findByRole("combobox", { name: "Team" });
    expect(within(picker).getByRole("option", { name: "Choose your team" })).toBeInTheDocument();
    await fillJustification(user, "Pen test lab");

    await user.click(submitButton());
    expect(posts).toHaveLength(0);
    expect(picker).toHaveAttribute("aria-invalid", "true");

    await user.selectOptions(picker, "Team-Sec");
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].body).toMatchObject({ justification: "Pen test lab", team: "Team-Sec" });
  });

  it("no team disables submit with the directory message", async () => {
    setMockSandbox({ teams: [] });
    const posts = recordPosts();
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent(NO_TEAM_TEXT);
    expect(submitButton()).toBeDisabled();
    expect(posts).toHaveLength(0);
  });

  it("an unreadable team directory says so, and is not the no-team message", async () => {
    setMockSandbox({ teams: null });
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/team directory/i);
    expect(alert).toHaveTextContent(/try again/i);
    expect(alert).not.toHaveTextContent("Team-…");
    expect(submitButton()).toBeDisabled();
    await user.type(await ready(), "Anything");
    expect(submitButton()).toBeDisabled();
    expect(posts).toHaveLength(0);
  });

  it("requires a justification", async () => {
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    const box = await ready();
    await user.click(submitButton());
    expect(box).toHaveAttribute("aria-invalid", "true");
    expect(posts).toHaveLength(0);
  });

  it("invalid jira ref blocks submit", async () => {
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    const jira = screen.getByLabelText("Jira ticket");
    await user.type(jira, "rnd 12");
    await user.tab();
    expect(await screen.findByText(/key like RND-1234 or an https:\/\/ link/)).toBeInTheDocument();
    await user.click(submitButton());
    expect(posts).toHaveLength(0);
  });

  it.each(["rnd-1234", "RND1234", "R-1", "http://jira.example.com/RND-1", "https://", "https://a b"])(
    "rejects the jira ref %j like the server",
    async (ref) => {
      const posts = recordPosts();
      const user = userEvent.setup();
      renderPage();
      await fillJustification(user);
      await user.type(screen.getByLabelText("Jira ticket"), ref);
      await user.click(submitButton());
      expect(screen.getByLabelText("Jira ticket")).toHaveAttribute("aria-invalid", "true");
      expect(posts).toHaveLength(0);
    },
  );

  it.each(["RND-1234", "AB1-7", "https://jira.example.org/browse/RND-1234"])(
    "accepts the jira ref %j and sends it trimmed",
    async (ref) => {
      const posts = recordPosts();
      const user = userEvent.setup();
      renderPage();
      await fillJustification(user);
      await user.type(screen.getByLabelText("Jira ticket"), `  ${ref}  `);
      await user.click(submitButton());
      await waitFor(() => expect(posts).toHaveLength(1));
      expect(posts[0].body).toMatchObject({ jira_ref: ref });
    },
  );

  it("sends no jira_ref and no purpose when the optional field is empty", async () => {
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(Object.keys(posts[0].body).sort()).toEqual(["justification"]);
  });

  it("existing lease shows the link instead of the form", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    renderPage();
    expect(await screen.findByText("You already have a sandbox")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /My sandbox/ })).toHaveAttribute("href", "/sandbox");
    expect(screen.queryByLabelText("What will you use it for?")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Request sandbox" })).not.toBeInTheDocument();
  });

  it.each<SandboxLeaseStatus>(["requested", "provisioning", "activating", "active", "frozen"])(
    "a %s lease counts as open",
    async (status) => {
      setMockSandbox({ lease: SANDBOX_LEASES[status] });
      renderPage();
      expect(await screen.findByText("You already have a sandbox")).toBeInTheDocument();
    },
  );

  it.each<SandboxLeaseStatus>(["ended", "failed"])("a %s lease does not block a new request", async (status) => {
    setMockSandbox({ lease: SANDBOX_LEASES[status] });
    renderPage();
    expect(await ready()).toBeInTheDocument();
    expect(screen.queryByText("You already have a sandbox")).not.toBeInTheDocument();
  });

  it("paused shows the paused state, keeps the terms, and has no form", async () => {
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    setMockSandbox({ accepting: false });
    renderPage();
    expect(await screen.findByText("New sandboxes are paused right now")).toBeInTheDocument();
    expect(screen.getByText(`${SANDBOX_TERMS.lease_days} days`)).toBeInTheDocument();
    expect(screen.queryByLabelText("What will you use it for?")).not.toBeInTheDocument();
  });

  it("double click sends one request with one key", async () => {
    const posts = recordPosts({ delayMs: 60 });
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.dblClick(submitButton());
    expect(await screen.findByRole("heading", { name: "Sandbox home" })).toBeInTheDocument();
    expect(posts).toHaveLength(1);
    expect(posts[0].key).toBeTruthy();
  });

  it("disables the button while the request is pending", async () => {
    recordPosts({ delayMs: 200 });
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    expect(await screen.findByRole("button", { name: "Requesting…" })).toBeDisabled();
  });

  it("success navigates to /sandbox", async () => {
    const posts = recordPosts();
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user, "  Reproduce a scan bug  ");
    await user.click(submitButton());
    expect(await screen.findByRole("heading", { name: "Sandbox home" })).toBeInTheDocument();
    expect(posts[0].body).toEqual({ justification: "Reproduce a scan bug" });
  });

  it("server refusal shows code and reference", async () => {
    refuse(422, "policy_violation", "New sandboxes are paused right now.");
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("policy_violation");
    expect(alert).toHaveTextContent("New sandboxes are paused right now.");
    expect(alert).toHaveTextContent("Reference: req-refused");
    expect(screen.queryByRole("heading", { name: "Sandbox home" })).not.toBeInTheDocument();
  });

  it("a 503 transient conflict is shown the same way, with no automatic retry", async () => {
    const posts = refuse(503, "transient", "Another request is in progress; try again.");
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("transient");
    expect(alert).toHaveTextContent("Another request is in progress");
    // Let any (unwanted) retry timer fire before counting.
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(posts).toHaveLength(1);
  });

  it("clicking again without an edit reuses the key, and any edit mints a new one", async () => {
    const posts = refuse(503, "transient", "Try again.");
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    await screen.findByRole("alert");
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1].key).toBe(posts[0].key);

    await user.type(await ready(), " more");
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(3));
    expect(posts[2].key).not.toBe(posts[0].key);
  });

  it("editing the jira ref also mints a new key", async () => {
    const posts = refuse(503, "transient", "Try again.");
    const user = userEvent.setup();
    renderPage();
    await fillJustification(user);
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(1));
    await user.type(screen.getByLabelText("Jira ticket"), "RND-1");
    await user.click(submitButton());
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1].key).not.toBe(posts[0].key);
  });

  it("shows the error state when /v1/sandbox/leases/mine fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({ code: "internal", message: "Sandbox store is down" }, { status: 500 }),
      ),
    );
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent("Sandbox store is down");
    expect(screen.queryByLabelText("What will you use it for?")).not.toBeInTheDocument();
  });

  it("keeps the typed text when a background refetch of mine fails", async () => {
    const user = userEvent.setup();
    const { queryClient } = renderPage();
    await fillJustification(user, "Do not lose me");
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () =>
        HttpResponse.json({ code: "internal", message: "blip" }, { status: 500 }),
      ),
    );
    await queryClient.refetchQueries({ queryKey: ["sandbox", "mine"] });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.getByLabelText("What will you use it for?")).toHaveValue("Do not lose me");
  });
});

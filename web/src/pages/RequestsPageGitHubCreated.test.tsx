import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { vi } from "vitest";
import type { GitHubRequestCreated } from "../api/types";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_USER } from "../mocks/data";
import { server } from "../mocks/server";
import { renderApp } from "../test/render";
import { RequestsPage } from "./RequestsPage";

const TEAM_CREATED: GitHubRequestCreated = {
  target_kind: "team",
  request_id: "req-2",
  status: "awaiting_approval",
  route: "approval",
  organization_id: "10000001",
  organization_login: "example-org",
  team_id: "11",
  team_name: "Platform",
  grant_mode: "permanent",
  github_login: "octocat",
  requested_duration_hours: null,
  approved_duration_hours: null,
  replayed: false,
};

const CREATED: GitHubRequestCreated = {
  request_id: "req-1",
  status: "awaiting_approval",
  route: "approval",
  organization_id: "o1",
  organization_login: "example-org",
  repository_id: "r1",
  repository_name: "repo-a",
  role: "write",
  github_login: "octocat",
  requested_duration_hours: 4,
  approved_duration_hours: null,
  replayed: false,
};

// The dialog's own flow is covered elsewhere; this stub only reports a created request.
let answer: GitHubRequestCreated;
vi.mock("../components/NewRequestDialog", () => ({
  NewRequestDialog: ({ onGitHubCreated }: { onGitHubCreated?: (created: GitHubRequestCreated) => void }) => (
    <button type="button" onClick={() => onGitHubCreated?.(answer)}>
      stub-create
    </button>
  ),
}));

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

describe("RequestsPage created-request notice", () => {
  it("names the team in the notice", async () => {
    answer = TEAM_CREATED;
    server.use(
      http.get(`${API_BASE}/v1/github/identity`, () =>
        HttpResponse.json({ web_requests_enabled: false, organizations: [] }),
      ),
    );
    const user = userEvent.setup();
    renderApp(<RequestsPage />, { route: "/requests" });

    await user.click(await screen.findByRole("button", { name: "New request" }));
    await user.click(await screen.findByRole("button", { name: "stub-create" }));

    expect(await screen.findByTestId("github-request-created")).toHaveTextContent(
      "GitHub request to join the team Platform is Awaiting approval.",
    );
  });

  it("shows a human status label, never the raw status, and can be dismissed", async () => {
    answer = CREATED;
    server.use(
      http.get(`${API_BASE}/v1/github/identity`, () =>
        HttpResponse.json({ web_requests_enabled: false, organizations: [] }),
      ),
    );
    const user = userEvent.setup();
    renderApp(<RequestsPage />, { route: "/requests" });

    await user.click(await screen.findByRole("button", { name: "New request" }));
    await user.click(await screen.findByRole("button", { name: "stub-create" }));

    const notice = await screen.findByTestId("github-request-created");
    expect(notice).toHaveTextContent("Awaiting approval");
    expect(notice).not.toHaveTextContent("awaiting_approval");
    expect(notice).toHaveTextContent("repo-a");

    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByTestId("github-request-created")).not.toBeInTheDocument();
  });
});

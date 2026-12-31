// Team membership requests in the New Request dialog. The real hooks and client
// run against msw, so the assertions are on what is actually sent.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { GitHubIdentity, GitHubTeam } from "../../api/types";
import { API_BASE } from "../../mocks/handlers";
import { server } from "../../mocks/server";
import { formatDateTime } from "../../lib/time";
import { createQueryClient } from "../../api/ApiProvider";
import { renderApp } from "../../test/render";
import { NewRequestDialog } from "../NewRequestDialog";

const TEAM_ORG = "10000001";
const FUTURE = "2099-01-02T03:04:00+00:00";

const ORG = {
  organization_id: TEAM_ORG,
  organization_login: "example-org",
  github_login: "alice-gh",
  github_user_id: "9001",
  unresolved_reason: null,
};
const OTHER_ORG = {
  organization_id: "org-b",
  organization_login: "playground",
  github_login: "alice-pg",
  github_user_id: "9002",
  unresolved_reason: null,
};

const TEAMS: GitHubTeam[] = [
  { team_id: "11", name: "Platform", slug: "platform", temporary_until: null },
  { team_id: "22", name: "Security", slug: "security", temporary_until: FUTURE },
  { team_id: "33", name: "Data", slug: "data", temporary_until: "2001-01-01T00:00:00+00:00" },
];

const LIMITS = { maximum_hours: 168, default_hours: 9 };

let identity: GitHubIdentity;
let limits: { maximum_hours: number; default_hours: number } | null;
let teams: GitHubTeam[];
let teamCalls: number;
let teamsFailing: boolean;
/** Holds the teams answer back, as a slow network would. */
let teamsGate: Promise<void> | undefined;
let posted: Record<string, unknown>[];
let sent: string[];
let keys: (string | null)[];
let postAnswer: () => Response;

const failure = (status: number, code: string, message: string) =>
  HttpResponse.json({ code, message, request_id: "ref-1" }, { status });

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

beforeEach(() => {
  identity = { web_requests_enabled: true, teams_enabled: true, organizations: [ORG] };
  teams = TEAMS;
  limits = LIMITS;
  teamCalls = 0;
  teamsFailing = false;
  teamsGate = undefined;
  posted = [];
  sent = [];
  keys = [];
  postAnswer = () =>
    HttpResponse.json(
      {
        request_id: "req-1",
        status: "awaiting_approval",
        route: "approval",
        organization_id: TEAM_ORG,
        organization_login: "example-org",
        target_kind: "team",
        team_id: "11",
        team_name: "Platform",
        grant_mode: "temporary",
        github_login: "alice-gh",
        requested_duration_hours: 9,
        approved_duration_hours: null,
        replayed: false,
      },
      { status: 201 },
    );
  server.use(
    http.get(`${API_BASE}/v1/github/identity`, () => HttpResponse.json(identity)),
    http.get(`${API_BASE}/v1/github/repositories`, () =>
      HttpResponse.json({
        items: [
          {
            repository_id: "R_1",
            node_id: "N_1",
            name: "example-org/api",
            organization_id: TEAM_ORG,
            organization_login: "example-org",
            private: true,
            archived: false,
            writable: true,
          },
        ],
        generation: 1,
        organization_id: TEAM_ORG,
        published_at: "2026-12-24T00:00:00Z",
      }),
    ),
    http.get(`${API_BASE}/v1/github/teams`, async () => {
      teamCalls += 1;
      await teamsGate;
      if (teamsFailing) return failure(503, "github_catalog_unavailable", "The team list is not available right now.");
      return HttpResponse.json({
        organization_id: TEAM_ORG,
        teams,
        published_at: "2026-12-24T00:00:00Z",
        duration_limits: limits,
      });
    }),
    http.post(`${API_BASE}/v1/github/requests`, async ({ request }) => {
      const text = await request.text();
      sent.push(text);
      posted.push(JSON.parse(text) as Record<string, unknown>);
      keys.push(request.headers.get("idempotency-key"));
      return postAnswer();
    }),
  );
});

type User = ReturnType<typeof userEvent.setup>;
const BASE_PANEL = [
  "<div class=\"space-y-4 rounded-lg border border-border-subtle bg-surface-raised p-4\">",
  "<div>",
  "<span class=\"mb-1 block text-xs font-medium text-ink-muted\">GitHub access is granted to</span>",
  "<p data-testid=\"github-login\" class=\"text-sm text-ink\">alice-gh</p>",
  "<p class=\"mt-1 text-xs text-ink-muted\">Repository access can be requested only for yourself.</p>",
  "</div>",
  "<div>",
  "<label for=\"new-request-github-repo-search\" class=\"mb-1 block text-xs font-medium text-ink-muted\">Search repositories</label>",
  "<input class=\"h-9 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink placeholder:text-ink-muted focus:border-accent disabled:cursor-not-allowed disabled:opacity-50\" id=\"new-request-github-repo-search\" placeholder=\"owner/name\" value=\"\">",
  "</div>",
  "<div>",
  "<label for=\"new-request-github-repo\" class=\"mb-1 block text-xs font-medium text-ink-muted\">Repository</label>",
  "<select class=\"h-9 rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink focus:border-accent disabled:cursor-not-allowed disabled:opacity-50\" id=\"new-request-github-repo\">",
  "<option value=\"\">Select a repository…</option>",
  "<option value=\"R_1\">example-org/api</option>",
  "</select>",
  "</div>",
  "<div>",
  "<label for=\"new-request-github-role\" class=\"mb-1 block text-xs font-medium text-ink-muted\">Role</label>",
  "<select class=\"h-9 rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink focus:border-accent disabled:cursor-not-allowed disabled:opacity-50\" id=\"new-request-github-role\">",
  "<option value=\"\">Select a role…</option>",
  "<option value=\"read\">read</option>",
  "<option value=\"triage\">triage</option>",
  "<option value=\"write\">write</option>",
  "<option value=\"maintain\">maintain</option>",
  "<option value=\"admin\">admin</option>",
  "</select>",
  "</div>",
  "<div>",
  "<label for=\"new-request-github-duration\" class=\"mb-1 block text-xs font-medium text-ink-muted\">Duration</label>",
  "<select class=\"h-9 rounded-lg border-[1.5px] border-border-strong bg-input px-3 text-sm text-ink focus:border-accent disabled:cursor-not-allowed disabled:opacity-50\" id=\"new-request-github-duration\">",
  "<option value=\"\">Role default</option>",
  "<option value=\"1\">1 hour</option>",
  "<option value=\"2\">2 hours</option>",
  "<option value=\"4\">4 hours</option>",
  "<option value=\"8\">8 hours</option>",
  "<option value=\"12\">12 hours</option>",
  "<option value=\"24\">24 hours</option>",
  "</select>",
  "</div>",
  "<p data-testid=\"github-keep-work-warning\" class=\"text-xs text-ink-muted\">Before access ends, push your work to the original repository or keep a local clone, because GitHub can delete forks of private repositories.</p>",
  "<p data-testid=\"github-admin-scope-note\" class=\"border-t border-border-subtle pt-3 text-xs text-ink-muted\">Admin is granted temporarily and expiry does not remove permanent access you already had — it restores your existing direct permission rather than removing it.</p>",
  "</div>",
].join("");

/** Opens the dialog on the live GitHub panel. */
async function openGitHub(
  onGitHubCreated?: (created: unknown) => void,
  { onOpenChange = () => {}, queryClient }: Partial<{ onOpenChange: (open: boolean) => void; queryClient: ReturnType<typeof createQueryClient> }> = {},
) {
  const user = userEvent.setup();
  const view = renderApp(
    <NewRequestDialog open onOpenChange={onOpenChange} onGitHubCreated={onGitHubCreated} />,
    { queryClient },
  );
  await user.selectOptions(screen.getByLabelText(/provider/i), "github");
  await screen.findByTestId("github-login");
  return { user, ...view };
}

async function chooseTeam(user: User) {
  await user.click(await screen.findByRole("radio", { name: "Team" }));
}

async function pickTeam(user: User, teamId: string) {
  await chooseTeam(user);
  await screen.findByRole("option", { name: "Platform" });
  await user.selectOptions(screen.getByLabelText("Team", { selector: "select" }), teamId);
}

const submit = () => screen.getByRole("button", { name: /submit request|retry/i });

async function fillRepository(user: User) {
  await screen.findByRole("option", { name: "example-org/api" });
  await user.selectOptions(screen.getByLabelText(/^repository$/i, { selector: "select" }), "R_1");
  await user.selectOptions(screen.getByLabelText(/^role$/i), "write");
}

/** Lets the queries behind the panel answer before its markup is read. */
async function settledMarkup() {
  await screen.findByRole("option", { name: "example-org/api" });
  await new Promise((resolve) => setTimeout(resolve, 30));
  // The panel's ids are fixed strings, so two renders compare byte for byte.
  return screen.getByRole("dialog").innerHTML;
}

describe("the Repository or Team choice", () => {
  it("appears only when teams are enabled for that organization", async () => {
    const markups: string[] = [];
    for (const teamsEnabled of [undefined, false]) {
      identity = { web_requests_enabled: true, organizations: [ORG], teams_enabled: teamsEnabled };
      const { unmount } = await openGitHub();
      markups.push(await settledMarkup());
      expect(screen.queryByRole("radio")).toBeNull();
      unmount();
    }
    expect(markups[1]).toBe(markups[0]);
    expect(teamCalls).toBe(0);
  });

  it("is absent for another organization, and returns for the team organization", async () => {
    identity = { web_requests_enabled: true, teams_enabled: true, organizations: [ORG, OTHER_ORG] };
    const { user } = await openGitHub();
    await screen.findByRole("radio", { name: "Team" });
    await chooseTeam(user);

    await user.selectOptions(screen.getByLabelText("Organization"), "org-b");

    expect(screen.queryByRole("radio")).toBeNull();
    expect(screen.queryByLabelText("Team", { selector: "select" })).toBeNull();
    expect(screen.getByLabelText(/^repository$/i, { selector: "select" })).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Organization"), TEAM_ORG);
    expect(screen.getByRole("radio", { name: "Team" })).toBeInTheDocument();
  });

  it("keeps the team wording if the live panel drops after Team was chosen", async () => {
    const { user, queryClient } = await openGitHub();
    await chooseTeam(user);
    server.use(http.get(`${API_BASE}/v1/github/identity`, () => failure(503, "github_busy", "busy")));
    await queryClient.invalidateQueries({ queryKey: ["github-identity"] });

    await screen.findByTestId("github-principal");
    expect(screen.getByText("Team membership can be requested only for yourself.")).toBeInTheDocument();
    expect(screen.queryByText("Repository access can be requested only for yourself.")).toBeNull();
    expect(screen.queryByRole("radio")).toBeNull();
    expect(submit()).toBeDisabled();
  });

  it("goes back to Repository, with nothing chosen, when the organization changes", async () => {
    identity = { web_requests_enabled: true, teams_enabled: true, organizations: [ORG, OTHER_ORG] };
    const { user } = await openGitHub();
    await pickTeam(user, "11");
    await user.selectOptions(screen.getByLabelText("Duration"), "permanent");

    await user.selectOptions(screen.getByLabelText("Organization"), "org-b");
    await user.selectOptions(screen.getByLabelText("Organization"), TEAM_ORG);

    expect(screen.getByRole("radio", { name: "Repository" })).toBeChecked();
    await chooseTeam(user);
    expect(screen.getByLabelText("Team", { selector: "select" })).toHaveValue("");
    expect(screen.getByLabelText("Duration")).toHaveValue("9");
  });

  // Captured by rendering NewRequestDialog.tsx as of 8c912e28, before team requests.
  it.each([undefined, false])("leaves the panel's markup as it was with teams %s", async (teamsEnabled) => {
    identity = { web_requests_enabled: true, organizations: [ORG], teams_enabled: teamsEnabled };
    await openGitHub();
    await settledMarkup();
    expect(screen.getByTestId("github-login").closest("div.rounded-lg")!.outerHTML).toBe(BASE_PANEL);
  });

  it("starts on Repository, with today's fields", async () => {
    await openGitHub();
    expect(await screen.findByRole("radio", { name: "Repository" })).toBeChecked();
    expect(screen.getByLabelText(/^role$/i)).toBeInTheDocument();
    expect(screen.queryByLabelText("Team", { selector: "select" })).toBeNull();
  });
});

describe("the team fields", () => {
  it("offers the teams, the durations and a justification", async () => {
    const { user } = await openGitHub();
    await chooseTeam(user);
    await screen.findByRole("option", { name: "Platform" });

    const duration = screen.getByLabelText("Duration");
    expect(Array.from(duration.querySelectorAll("option")).map((o) => [o.value, o.textContent])).toEqual([
      ["1", "1 hour"],
      ["2", "2 hours"],
      ["4", "4 hours"],
      ["8", "8 hours"],
      ["9", "9 hours (default)"],
      ["12", "12 hours"],
      ["24", "1 day"],
      ["48", "2 days"],
      ["72", "3 days"],
      ["168", "7 days"],
      ["permanent", "Permanent (always needs approval)"],
    ]);
    expect(duration).toHaveValue("9");
    expect(screen.getByLabelText("Justification")).toBeInTheDocument();
    expect(screen.queryByLabelText(/^role$/i)).toBeNull();
    expect(screen.queryByLabelText(/search repositories/i)).toBeNull();
    expect(screen.queryByTestId("github-admin-scope-note")).toBeNull();
    expect(screen.getByText("Team membership can be requested only for yourself.")).toBeInTheDocument();
    expect(screen.queryByText("Repository access can be requested only for yourself.")).toBeNull();
    expect(submit()).toBeDisabled();
  });

  it("says when a temporary membership ends only while that is in the future", async () => {
    const { user } = await openGitHub();
    await pickTeam(user, "22");
    const hint = `Temporary access until ${formatDateTime(FUTURE)}`;
    expect(screen.getByText(hint)).toBeInTheDocument();
    expect(screen.getByLabelText("Team", { selector: "select" })).toHaveAccessibleDescription(hint);

    // A past end, or none, says nothing and does not block the choice.
    for (const teamId of ["33", "11"]) {
      await user.selectOptions(screen.getByLabelText("Team", { selector: "select" }), teamId);
      expect(screen.queryByText(/temporary access until/i)).toBeNull();
    }
    await user.selectOptions(screen.getByLabelText("Team", { selector: "select" }), "22");
    await user.type(screen.getByLabelText("Justification"), "on call");
    expect(submit()).toBeEnabled();
  });

  it("says plainly that there is nothing to request", async () => {
    teams = [];
    const { user } = await openGitHub();
    await chooseTeam(user);
    expect(await screen.findByText("There are no teams you can request right now.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Team", { selector: "select" })).toBeNull();
    await user.type(screen.getByLabelText("Justification"), "on call");
    expect(submit()).toBeDisabled();
  });

  it("shows a failed list with a retry, and leaves the Repository form usable", async () => {
    teamsFailing = true;
    const { user } = await openGitHub();
    await chooseTeam(user);
    expect(await screen.findByRole("alert")).toHaveTextContent("The team list could not be loaded.");
    expect(submit()).toBeDisabled();

    await user.click(screen.getByRole("radio", { name: "Repository" }));
    expect(screen.queryByRole("alert")).toBeNull();
    await fillRepository(user);
    await user.type(screen.getByLabelText("Justification"), "ship a fix");
    expect(submit()).toBeEnabled();

    await chooseTeam(user);
    teamsFailing = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("option", { name: "Platform" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["succeeds", false],
    ["fails again", true],
  ])("keeps focus in the dialog, and Escape working, after a retry that %s", async (_outcome, stillFailing) => {
    teamsFailing = true;
    const onOpenChange = vi.fn();
    const { user } = await openGitHub(undefined, { onOpenChange });
    await chooseTeam(user);
    const retry = await screen.findByRole("button", { name: "Try again" });
    teamsFailing = stillFailing;
    let answer = () => {};
    teamsGate = new Promise<void>((resolve) => (answer = resolve));

    await user.click(retry);
    await screen.findByRole("status");
    expect(screen.getByRole("dialog")).toContainElement(document.activeElement as HTMLElement);
    answer();
    await screen.findByRole(stillFailing ? "alert" : "option", stillFailing ? {} : { name: "Platform" });
    expect(screen.getByRole("dialog")).toContainElement(document.activeElement as HTMLElement);
    await user.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("moves focus to the organization when the retried list belongs to another one", async () => {
    identity = { web_requests_enabled: true, teams_enabled: true, organizations: [ORG, OTHER_ORG] };
    teamsFailing = true;
    const { user } = await openGitHub();
    await user.selectOptions(screen.getByLabelText("Organization"), "org-b");
    await chooseTeam(user);
    const retry = await screen.findByRole("button", { name: "Try again" });
    teamsFailing = false;

    await user.click(retry);
    await waitFor(() => expect(screen.queryByRole("radio")).toBeNull());
    expect(screen.getByLabelText("Organization")).toHaveFocus();
  });

  it("asks for the list once, without the app's automatic retries", async () => {
    teamsFailing = true;
    const { user } = await openGitHub(undefined, { queryClient: createQueryClient() });
    await chooseTeam(user);
    expect(await screen.findByRole("alert")).toHaveTextContent("The team list could not be loaded.");
    expect(teamCalls).toBe(1);
  });
});

describe("the durations follow the policy limit", () => {
  const choices = () =>
    Array.from(screen.getByLabelText("Duration").querySelectorAll("option")).map((o) => o.value);

  it("offers nothing above the limit and preselects the default", async () => {
    limits = { maximum_hours: 1, default_hours: 1 };
    const { user } = await openGitHub();
    await pickTeam(user, "11");

    expect(choices()).toEqual(["1", "permanent"]);
    expect(screen.getByLabelText("Duration")).toHaveValue("1");
    await user.type(screen.getByLabelText("Justification"), "audit");
    await user.click(submit());
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ grant_mode: "temporary", duration_hours: 1 });
  });

  it("offers the role default, and sends no duration, when the policy is unknown", async () => {
    limits = null;
    const { user } = await openGitHub();
    await pickTeam(user, "11");

    expect(choices()).toEqual(["", "permanent"]);
    await user.type(screen.getByLabelText("Justification"), "audit");
    await user.click(submit());
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ grant_mode: "temporary" });
    expect(posted[0]).not.toHaveProperty("duration_hours");
  });
});

describe("the warning about forks", () => {
  it("is shown for temporary access, not for a permanent membership", async () => {
    const { user } = await openGitHub();
    expect(screen.getByTestId("github-keep-work-warning")).toHaveTextContent("keep a local clone");
    await pickTeam(user, "11");
    expect(screen.getByTestId("github-keep-work-warning")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Duration"), "permanent");
    expect(screen.queryByTestId("github-keep-work-warning")).toBeNull();
  });
});

describe("the request body", () => {
  it("sends the hours for a temporary request and no repository field", async () => {
    const created = vi.fn();
    const { user } = await openGitHub(created);
    await pickTeam(user, "11");
    await user.type(screen.getByLabelText("Justification"), "  on call  ");
    await user.click(submit());

    await waitFor(() => expect(created).toHaveBeenCalledTimes(1));
    expect(posted[0]).toStrictEqual({
      organization_id: TEAM_ORG,
      target_kind: "team",
      team_id: "11",
      grant_mode: "temporary",
      duration_hours: 9,
      justification: "on call",
      shown_github_user_id: "9001",
      shown_github_login: "alice-gh",
    });
    expect(created.mock.calls[0]![0]).toMatchObject({ target_kind: "team", team_name: "Platform" });
  });

  it("writes the repository body in the order it always had", async () => {
    const { user } = await openGitHub();
    await fillRepository(user);
    await user.selectOptions(screen.getByLabelText("Duration"), "4");
    await user.type(screen.getByLabelText("Justification"), "ship a fix");
    await user.click(submit());
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toBe(
      '{"organization_id":"10000001","repository_id":"R_1","role":"write","justification":"ship a fix",' +
        '"shown_github_user_id":"9001","shown_github_login":"alice-gh","requested_duration_hours":4}',
    );
  });

  it("sends the chosen hours", async () => {
    const { user } = await openGitHub();
    await pickTeam(user, "11");
    await user.selectOptions(screen.getByLabelText("Duration"), "168");
    await user.type(screen.getByLabelText("Justification"), "audit");
    await user.click(submit());
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ grant_mode: "temporary", duration_hours: 168 });
  });

  it("sends no duration for a permanent request", async () => {
    const { user } = await openGitHub();
    await pickTeam(user, "11");
    await user.selectOptions(screen.getByLabelText("Duration"), "permanent");
    await user.type(screen.getByLabelText("Justification"), "joined the team");
    await user.click(submit());

    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toStrictEqual({
      organization_id: TEAM_ORG,
      target_kind: "team",
      team_id: "11",
      grant_mode: "permanent",
      justification: "joined the team",
      shown_github_user_id: "9001",
      shown_github_login: "alice-gh",
    });
  });

  it("keeps today's body after switching back to Repository", async () => {
    const { user } = await openGitHub();
    await pickTeam(user, "11");
    await user.selectOptions(screen.getByLabelText("Duration"), "48");
    await user.click(screen.getByRole("radio", { name: "Repository" }));
    expect(screen.getByLabelText("Duration")).toHaveValue("");
    expect(screen.getByText("Repository access can be requested only for yourself.")).toBeInTheDocument();
    await fillRepository(user);
    await user.type(screen.getByLabelText("Justification"), "ship a fix");
    await user.click(submit());

    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toStrictEqual({
      organization_id: TEAM_ORG,
      repository_id: "R_1",
      role: "write",
      justification: "ship a fix",
      shown_github_user_id: "9001",
      shown_github_login: "alice-gh",
    });
  });

  it.each([
    [403, "team_blocked", "That team cannot be requested."],
    [409, "temporary_active", "You already have temporary access to this team."],
  ])("shows the server's text for a %s refusal, and a retry reuses the key", async (status, code, message) => {
    postAnswer = () => failure(status, code, message);
    const { user } = await openGitHub();
    await pickTeam(user, "11");
    await user.type(screen.getByLabelText("Justification"), "on call");
    await user.click(submit());

    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(keys).toHaveLength(2));
    expect(keys[1]).toBe(keys[0]);

    // An edit is a new attempt.
    await user.selectOptions(screen.getByLabelText("Duration"), "2");
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(keys).toHaveLength(3));
    expect(keys[2]).not.toBe(keys[0]);
  });
});

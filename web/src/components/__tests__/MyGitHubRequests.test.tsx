import { render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../../api/ApiError";
import { formatDateTime } from "../../lib/time";
import { MyGitHubRequests } from "../MyGitHubRequests";

type Row = Record<string, unknown>;
let identityState: { data?: { web_requests_enabled: boolean; organizations: [] }; isError: boolean; isPending: boolean };
let listState: { data?: { requests: Row[]; count: number; truncated: boolean }; isError: boolean; isPending: boolean; error: unknown };
let listEnabled: boolean | undefined;

vi.mock("../../api/github", () => ({
  useGitHubIdentity: () => identityState,
  useMyGitHubRequests: (enabled: boolean) => {
    listEnabled = enabled;
    return listState;
  },
}));

function row(over: Row = {}): Row {
  return {
    request_id: "req-1",
    organization_id: "o1",
    organization_login: "example-org",
    repository_id: "r1",
    repository_name: "repo-a",
    role: "write",
    status: "granted",
    status_reason: null,
    source: "web",
    requested_at: "2026-12-20T10:00:00Z",
    requested_duration_hours: 4,
    approved_duration_hours: 4,
    expires_at: "2026-12-20T14:00:00Z",
    ...over,
  };
}

beforeEach(() => {
  identityState = { data: { web_requests_enabled: true, organizations: [] }, isError: false, isPending: false };
  listState = { data: { requests: [row()], count: 1, truncated: false }, isError: false, isPending: false, error: null };
  listEnabled = undefined;
});

describe("MyGitHubRequests", () => {
  it("renders nothing when web_requests_enabled is false", () => {
    identityState = { data: { web_requests_enabled: false, organizations: [] }, isError: false, isPending: false };
    const { container } = render(<MyGitHubRequests />);
    expect(container).toBeEmptyDOMElement();
    expect(listEnabled).toBe(false);
  });

  it("renders nothing when a failed identity refetch still carries stale enabled data", () => {
    identityState = { data: { web_requests_enabled: true, organizations: [] }, isError: true, isPending: false };
    const { container } = render(<MyGitHubRequests />);
    expect(container).toBeEmptyDOMElement();
    expect(listEnabled).toBe(false);
  });

  it("renders nothing when identity fails", () => {
    identityState = { isError: true, isPending: false };
    const { container } = render(<MyGitHubRequests />);
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing when the list answers 409 github_confirm_in_slack", () => {
    listState = {
      isError: true, isPending: false, data: undefined,
      error: new ApiError({ code: "github_confirm_in_slack", message: "x", requestId: null, status: 409 }),
    };
    const { container } = render(<MyGitHubRequests />);
    expect(container).toBeEmptyDOMElement();
  });

  it("lists rows with repository link, role, status chip, source and expiry", () => {
    listState.data = {
      requests: [
        row(),
        row({ request_id: "req-2", organization_login: "example-playground", repository_name: "my repo/x", status: "awaiting_approval", source: "mcp", expires_at: null }),
      ],
      count: 2,
      truncated: false,
    };
    render(<MyGitHubRequests />);
    const link = screen.getByRole("link", { name: "example-org/repo-a" });
    expect(link).toHaveAttribute("href", "https://github.com/example-org/repo-a");
    const link2 = screen.getByRole("link", { name: "example-playground/my repo/x" });
    expect(link2).toHaveAttribute("href", "https://github.com/example-playground/my%20repo%2Fx");
    const r1 = screen.getAllByRole("row")[1];
    expect(within(r1).getByText("write")).toBeInTheDocument();
    expect(within(r1).getByText("Granted")).toBeInTheDocument();
    expect(within(r1).getByText(formatDateTime("2026-12-20T14:00:00Z"))).toBeInTheDocument();
    expect(within(screen.getAllByRole("row")[2]).getByText("—")).toBeInTheDocument();
    expect(within(r1).getByText("web")).toBeInTheDocument();
    expect(within(screen.getAllByRole("row")[2]).getByText("Awaiting approval")).toBeInTheDocument();
    expect(within(screen.getAllByRole("row")[2]).getByText("mcp")).toBeInTheDocument();
  });

  it("renders the id without a link when the repository or organization name is null", () => {
    listState.data = {
      requests: [row({ repository_name: null, repository_id: "r-123" }), row({ request_id: "req-3", organization_login: null, repository_id: "r-456" })],
      count: 2,
      truncated: false,
    };
    render(<MyGitHubRequests />);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText("r-123")).toBeInTheDocument();
    expect(screen.getByText("r-456")).toBeInTheDocument();
  });

  it("shows the identity-unresolved message on 409 github_identity_unresolved", () => {
    listState = {
      isError: true, isPending: false, data: undefined,
      error: new ApiError({ code: "github_identity_unresolved", message: "server text", requestId: null, status: 409 }),
    };
    render(<MyGitHubRequests />);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Your GitHub account could not be resolved, so your GitHub requests cannot be listed. Ask an operator to check your GitHub SAML link.",
    );
  });

  it("shows a short retry message on 503 github_busy", () => {
    listState = {
      isError: true, isPending: false, data: undefined,
      error: new ApiError({ code: "github_busy", message: "x", requestId: null, status: 503 }),
    };
    render(<MyGitHubRequests />);
    expect(screen.getByRole("alert")).toHaveTextContent(/try again/i);
  });

  it("says the list is partial when truncated is true", () => {
    listState.data = { requests: [row()], count: 1, truncated: true };
    render(<MyGitHubRequests />);
    expect(screen.getByText(/partial|not all|showing only/i)).toBeInTheDocument();
  });
});

function teamRow(over: Row = {}): Row {
  return {
    target_kind: "team",
    request_id: "req-team",
    organization_id: "10000001",
    organization_login: "example-org",
    team_id: "11",
    team_name: "Platform",
    grant_mode: "temporary",
    status: "granted",
    status_reason: null,
    source: "web",
    requested_at: "2026-12-20T10:00:00Z",
    requested_duration_hours: 9,
    approved_duration_hours: 9,
    expires_at: "2026-12-20T19:00:00Z",
    ...over,
  };
}

function show(...requests: Row[]) {
  listState.data = { requests, count: requests.length, truncated: false };
  render(<MyGitHubRequests />);
  return screen.getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell").map((c) => c.textContent));
}

describe("MyGitHubRequests team rows", () => {
  it("shows the team name and the expiry of a temporary membership", () => {
    const [team] = show(teamRow());
    expect(team![0]).toBe("Team: Platform");
    expect(team![1]).toBe("Member");
    expect(team![5]).toBe(formatDateTime("2026-12-20T19:00:00Z"));
    expect(screen.getByRole("columnheader", { name: "Repository or team" })).toBeInTheDocument();
  });

  it("says Permanent for a permanent membership, and keeps a dash for a repository without expiry", () => {
    const [team, repository] = show(
      teamRow({ grant_mode: "permanent", expires_at: null, requested_duration_hours: null, approved_duration_hours: null }),
      row({ expires_at: null }),
    );
    expect(team![5]).toBe("Permanent");
    expect(repository![0]).toBe("example-org/repo-a");
    expect(repository![5]).toBe("—");
  });

  it("does not call a team without expiry, or of an unknown mode, permanent", () => {
    const rows = show(
      teamRow({ expires_at: null }),
      teamRow({ request_id: "req-odd", grant_mode: "forever", expires_at: null }),
    );
    expect(rows.map((cells) => cells[5])).toEqual(["—", "—"]);
  });

  it("falls back to the team id when the name is unknown", () => {
    const [team] = show(teamRow({ team_name: null }));
    expect(team![0]).toBe("Team: 11");
  });

  it("keeps the other rows when one is of an unknown type", () => {
    const rows = show({ target_kind: "project", request_id: "req-new", status: "granted", source: "web", requested_at: "2026-12-20T10:00:00Z" }, row(), teamRow());
    expect(rows.map((cells) => cells[0])).toEqual(["—", "example-org/repo-a", "Team: Platform"]);
    expect(rows[0]![1]).toBe("—");
    expect(rows[0]![5]).toBe("—");
  });

  it("does not break on an unknown row with no status", () => {
    const rows = show({ target_kind: "project", request_id: "req-bare" }, row());
    expect(rows.map((cells) => cells[0])).toEqual(["—", "example-org/repo-a"]);
    expect(rows[0]![2]).toBe("—");
  });

  it("keeps the repository headings when there are only repository rows", () => {
    show(row());
    expect(screen.getByRole("columnheader", { name: "Repository" })).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Repository or team" })).toBeNull();
  });
});
